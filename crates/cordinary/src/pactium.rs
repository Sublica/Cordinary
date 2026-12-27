//! Zero-I/O Pactium v1 (`pactium.v1`) light-client proof verifier.
//!
//! Byte-for-byte compatible with `Pactium` (`pactium@1.0.0`, `vectors/v1/*.json`):
//! - Strict RFC 8785 JCS with Unicode NFC on keys & strings, safe integers only
//! - RFC 8949 §4.2 deterministic CBOR encoder & strict decoder
//! - Domain-separated SHA-256 (`protocol_hash`) and `cid:sha256:<hex>`
//! - RFC 6962 transparency-log Merkle tree root, inclusion & consistency proofs
//! - FIPS 204 ML-DSA-87 `SignedEnvelope` / `SignedReceipt` & quorum policies
//! - MPC Shamir GF(256) (`0x11b`) verifiable share commitments & HKDF/HMAC-SHA256
//!   epoch blind write tokens
//! - Blind-commitment Hash-DAG consistency & split-view / equivocation detection
//! - Verifiable `(prevStateRoot, deltaMerkleRoot, nextStateRoot)` `SnapshotProof`

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use unicode_normalization::UnicodeNormalization;

use crate::{
    error::{Error, ErrorCode, Stage},
    provider::{DigestProvider, KdfProvider, PqSignatureProvider, RustCryptoProvider},
};

pub const PACTIUM_PROTOCOL: &str = "pactium.v1";
pub const PACTIUM_ENVELOPE_VERSION: u64 = 1;
pub const PACTIUM_CRYPTO_SUITE: &str = "pq-mldsa87-v1";
pub const PACTIUM_ALG_ML_DSA_87: &str = "ml-dsa-87";
pub const MAX_ENVELOPE_SIGNATURES: usize = 64;
pub const MAX_SAFE_JCS_INTEGER: i64 = 9_007_199_254_740_991;
pub const MIN_SAFE_JCS_INTEGER: i64 = -9_007_199_254_740_991;

pub const ENVELOPE_DOMAIN_DEFAULT: &str = "pactium.v1.envelope";
pub const ENVELOPE_DOMAIN_RECEIPT: &str = "pactium.v1.receipt";
pub const ENVELOPE_DOMAIN_BLIND_COMMIT: &str = "pactium.v1.blind-commit";
pub const ENVELOPE_DOMAIN_SNAPSHOT: &str = "pactium.v1.snapshot";
pub const ENVELOPE_DOMAIN_SNAPSHOT_LEGACY: &str = "pactium.snapshot.v1";
pub const ENVELOPE_DOMAIN_LEDGER_HEAD: &str = "pactium.v1.ledger-head";
pub const ENVELOPE_DOMAIN_EPOCH_TRANSITION: &str = "pactium.v1.epoch-transition";
pub const ENVELOPE_DOMAIN_ROOM_CONFIG: &str = "pactium.v1.room-config";

pub const PROOF_TYPE_LEDGER_INCLUSION: &str = "ledger.inclusion.audit-path";
pub const PROOF_TYPE_LEDGER_CONSISTENCY: &str = "ledger.consistency.audit-path";

const BLIND_TOKEN_KEY_SALT: &[u8] = b"pactium.v1.blind-token.salt";
const BLIND_TOKEN_DOMAIN: &str = "pactium.v1.blind-token\0";
const D_DAG_EVENT_HASH: &[u8] = b"PACTIUM-V1/DAG/EVENT\0";
const D_SNAPSHOT_NEXT_STATE: &[u8] = b"PACTIUM-V1/SNAPSHOT/NEXT-STATE-ROOT\0";
const MERKLE_LEAF_PREFIX: u8 = 0x00;
const MERKLE_NODE_PREFIX: u8 = 0x01;

/// Public-key resolver mapping a signer `keyId` to raw ML-DSA-87 verifying key bytes.
pub type KeyResolver<'a> = dyn Fn(&str) -> Option<Vec<u8>> + 'a;

type CausalStateKey = (u64, Vec<[u8; 32]>, [u8; 32]);

// ============================================================================
// 1. Strict RFC 8785 JCS + Unicode NFC Canonicalization
// ============================================================================

/// Normalizes a JSON [`Value`] for Pactium JCS: applies Unicode NFC to all
/// object keys and string values, rejecting post-NFC key collisions and floats.
pub fn normalize_jcs_value(value: &Value) -> Result<Value, Error> {
    normalize_jcs_value_inner(value, 0)
}

fn normalize_jcs_value_inner(value: &Value, depth: usize) -> Result<Value, Error> {
    if depth > 64 {
        return Err(Error::terminal(
            ErrorCode::BoundExceeded,
            Stage::Representation,
        ));
    }
    match value {
        Value::Null | Value::Bool(_) => Ok(value.clone()),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                if !(MIN_SAFE_JCS_INTEGER..=MAX_SAFE_JCS_INTEGER).contains(&i) {
                    return Err(Error::terminal(
                        ErrorCode::BoundExceeded,
                        Stage::Representation,
                    ));
                }
                Ok(Value::Number(i.into()))
            } else if let Some(u) = num.as_u64() {
                if u > MAX_SAFE_JCS_INTEGER as u64 {
                    return Err(Error::terminal(
                        ErrorCode::BoundExceeded,
                        Stage::Representation,
                    ));
                }
                Ok(Value::Number(u.into()))
            } else {
                Err(Error::terminal(
                    ErrorCode::NonCanonicalRepresentation,
                    Stage::Representation,
                ))
            }
        }
        Value::String(s) => Ok(Value::String(s.nfc().collect())),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(normalize_jcs_value_inner(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let nfc_k: String = k.nfc().collect();
                if out.contains_key(&nfc_k) {
                    return Err(Error::terminal(
                        ErrorCode::NonCanonicalRepresentation,
                        Stage::Representation,
                    ));
                }
                out.insert(nfc_k, normalize_jcs_value_inner(v, depth + 1)?);
            }
            Ok(Value::Object(out))
        }
    }
}

/// Strict RFC 8785 JCS canonical JSON serializer with Unicode NFC on keys and
/// string values, safe integers only, and UTF-16 code-unit key ordering.
pub fn canonicalize_jcs(value: &Value) -> Result<String, Error> {
    let normalized = normalize_jcs_value(value)?;
    let mut out = String::new();
    write_jcs_value(&normalized, &mut out, 0)?;
    Ok(out)
}

/// Parses raw UTF-8 JSON bytes while strictly rejecting duplicate object keys
/// (both exact and post-Unicode-NFC collisions), floats, exponents, unsafe
/// integers, and trailing bytes.
pub fn parse_strict_jcs_json(bytes: &[u8]) -> Result<Value, Error> {
    let text = core::str::from_utf8(bytes)
        .map_err(|_| Error::terminal(ErrorCode::InvalidRepresentation, Stage::Representation))?;
    let mut parser = StrictJsonParser::new(text);
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(Error::terminal(
            ErrorCode::InvalidRepresentation,
            Stage::Representation,
        ));
    }
    Ok(value)
}

// ============================================================================
// 2. Pactium RFC 8949 §4.2 Deterministic CBOR
// ============================================================================

/// Value model for Pactium RFC 8949 §4.2 deterministic CBOR (`canonical-cbor.json`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PactiumCborValue {
    Null,
    Bool(bool),
    Integer(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<PactiumCborValue>),
    Map(BTreeMap<String, PactiumCborValue>),
}

impl PactiumCborValue {
    pub fn from_json(value: &Value) -> Result<Self, Error> {
        let normalized = normalize_jcs_value(value)?;
        Self::from_normalized_json(&normalized, 0)
    }

    fn from_normalized_json(value: &Value, depth: usize) -> Result<Self, Error> {
        if depth > 64 {
            return Err(Error::terminal(
                ErrorCode::BoundExceeded,
                Stage::Representation,
            ));
        }
        match value {
            Value::Null => Ok(Self::Null),
            Value::Bool(b) => Ok(Self::Bool(*b)),
            Value::Number(n) => {
                let i = n.as_i64().ok_or_else(|| {
                    Error::terminal(ErrorCode::NonCanonicalRepresentation, Stage::Representation)
                })?;
                if !(MIN_SAFE_JCS_INTEGER..=MAX_SAFE_JCS_INTEGER).contains(&i) {
                    return Err(Error::terminal(
                        ErrorCode::BoundExceeded,
                        Stage::Representation,
                    ));
                }
                Ok(Self::Integer(i))
            }
            Value::String(s) => Ok(Self::Text(s.nfc().collect())),
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::from_normalized_json(item, depth + 1)?);
                }
                Ok(Self::Array(out))
            }
            Value::Object(map) => {
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    let nfc_k: String = k.nfc().collect();
                    if out.contains_key(&nfc_k) {
                        return Err(Error::terminal(
                            ErrorCode::NonCanonicalRepresentation,
                            Stage::Representation,
                        ));
                    }
                    out.insert(nfc_k, Self::from_normalized_json(v, depth + 1)?);
                }
                Ok(Self::Map(out))
            }
        }
    }
}

/// Encodes a [`PactiumCborValue`] into RFC 8949 §4.2 deterministic CBOR.
pub fn encode_pactium_cbor(value: &PactiumCborValue) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    encode_cbor_inner(value, &mut out, 0)?;
    Ok(out)
}

/// Decodes RFC 8949 §4.2 deterministic CBOR, strictly rejecting non-canonical
/// integer widths, floats, indefinite lengths, duplicate keys, non-canonical
/// map key order, and trailing bytes.
pub fn decode_pactium_cbor(bytes: &[u8]) -> Result<PactiumCborValue, Error> {
    let mut pos = 0_usize;
    let value = decode_cbor_inner(bytes, &mut pos, 0)?;
    if pos != bytes.len() {
        return Err(Error::terminal(
            ErrorCode::InvalidRepresentation,
            Stage::Representation,
        ));
    }
    Ok(value)
}

fn encode_cbor_head(major: u8, val: u64, out: &mut Vec<u8>) {
    let hi = major << 5;
    if val < 24 {
        out.push(hi | (val as u8));
    } else if val <= u64::from(u8::MAX) {
        out.push(hi | 24);
        out.push(val as u8);
    } else if val <= u64::from(u16::MAX) {
        out.push(hi | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u64::from(u32::MAX) {
        out.push(hi | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(hi | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_cbor_inner(
    value: &PactiumCborValue,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), Error> {
    if depth > 64 {
        return Err(Error::terminal(
            ErrorCode::BoundExceeded,
            Stage::Representation,
        ));
    }
    match value {
        PactiumCborValue::Null => out.push(0xf6),
        PactiumCborValue::Bool(false) => out.push(0xf4),
        PactiumCborValue::Bool(true) => out.push(0xf5),
        PactiumCborValue::Integer(i) => {
            if !(MIN_SAFE_JCS_INTEGER..=MAX_SAFE_JCS_INTEGER).contains(i) {
                return Err(Error::terminal(
                    ErrorCode::BoundExceeded,
                    Stage::Representation,
                ));
            }
            if *i >= 0 {
                encode_cbor_head(0, *i as u64, out);
            } else {
                encode_cbor_head(1, (-1 - *i) as u64, out);
            }
        }
        PactiumCborValue::Bytes(b) => {
            encode_cbor_head(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        PactiumCborValue::Text(s) => {
            let nfc: String = s.nfc().collect();
            encode_cbor_head(3, nfc.len() as u64, out);
            out.extend_from_slice(nfc.as_bytes());
        }
        PactiumCborValue::Array(items) => {
            encode_cbor_head(4, items.len() as u64, out);
            for item in items {
                encode_cbor_inner(item, out, depth + 1)?;
            }
        }
        PactiumCborValue::Map(map) => {
            let mut entries: Vec<(Vec<u8>, &PactiumCborValue)> = Vec::with_capacity(map.len());
            for (k, v) in map {
                let nfc_k: String = k.nfc().collect();
                let mut key_buf = Vec::with_capacity(nfc_k.len() + 9);
                encode_cbor_head(3, nfc_k.len() as u64, &mut key_buf);
                key_buf.extend_from_slice(nfc_k.as_bytes());
                entries.push((key_buf, v));
            }
            // RFC 8949 §4.2.1: bytewise lexicographic sort of encoded keys
            // (length-first then unsigned bytes is identical for CBOR text keys).
            entries.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
            for pair in entries.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(Error::terminal(
                        ErrorCode::NonCanonicalRepresentation,
                        Stage::Representation,
                    ));
                }
            }
            encode_cbor_head(5, entries.len() as u64, out);
            for (key_bytes, val) in entries {
                out.extend_from_slice(&key_bytes);
                encode_cbor_inner(val, out, depth + 1)?;
            }
        }
    }
    Ok(())
}

fn decode_cbor_head(bytes: &[u8], pos: &mut usize) -> Result<(u8, u64), Error> {
    let initial = *bytes
        .get(*pos)
        .ok_or_else(|| Error::terminal(ErrorCode::InvalidRepresentation, Stage::Representation))?;
    *pos += 1;
    let major = initial >> 5;
    let add = initial & 0x1f;
    let val = match add {
        0..=23 => u64::from(add),
        24 => {
            let v = u64::from(*bytes.get(*pos).ok_or_else(repr_invalid)?);
            *pos += 1;
            if v < 24 {
                return Err(repr_non_canonical());
            }
            v
        }
        25 => {
            let slice = bytes.get(*pos..*pos + 2).ok_or_else(repr_invalid)?;
            *pos += 2;
            let v = u64::from(u16::from_be_bytes([slice[0], slice[1]]));
            if v <= u64::from(u8::MAX) {
                return Err(repr_non_canonical());
            }
            v
        }
        26 => {
            let slice = bytes.get(*pos..*pos + 4).ok_or_else(repr_invalid)?;
            *pos += 4;
            let v = u64::from(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]));
            if v <= u64::from(u16::MAX) {
                return Err(repr_non_canonical());
            }
            v
        }
        27 => {
            let slice = bytes.get(*pos..*pos + 8).ok_or_else(repr_invalid)?;
            *pos += 8;
            let v = u64::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]);
            if v <= u64::from(u32::MAX) {
                return Err(repr_non_canonical());
            }
            v
        }
        // Indefinite length (31) or reserved (28..=30)
        _ => return Err(repr_non_canonical()),
    };
    Ok((major, val))
}

fn decode_cbor_inner(
    bytes: &[u8],
    pos: &mut usize,
    depth: usize,
) -> Result<PactiumCborValue, Error> {
    if depth > 64 {
        return Err(Error::terminal(
            ErrorCode::BoundExceeded,
            Stage::Representation,
        ));
    }
    let initial = *bytes.get(*pos).ok_or_else(repr_invalid)?;
    if (initial >> 5) == 7 {
        *pos += 1;
        return match initial & 0x1f {
            20 => Ok(PactiumCborValue::Bool(false)),
            21 => Ok(PactiumCborValue::Bool(true)),
            22 => Ok(PactiumCborValue::Null),
            // Floats (25/26/27), break (31), or unsupported simples rejected.
            _ => Err(repr_non_canonical()),
        };
    }

    let (major, val) = decode_cbor_head(bytes, pos)?;
    match major {
        0 => {
            if val > MAX_SAFE_JCS_INTEGER as u64 {
                return Err(Error::terminal(
                    ErrorCode::BoundExceeded,
                    Stage::Representation,
                ));
            }
            Ok(PactiumCborValue::Integer(val as i64))
        }
        1 => {
            if val >= MAX_SAFE_JCS_INTEGER as u64 {
                return Err(Error::terminal(
                    ErrorCode::BoundExceeded,
                    Stage::Representation,
                ));
            }
            Ok(PactiumCborValue::Integer(-1 - (val as i64)))
        }
        2 => {
            let len = usize::try_from(val).map_err(|_| repr_invalid())?;
            let slice = bytes.get(*pos..*pos + len).ok_or_else(repr_invalid)?;
            *pos += len;
            Ok(PactiumCborValue::Bytes(slice.to_vec()))
        }
        3 => {
            let len = usize::try_from(val).map_err(|_| repr_invalid())?;
            let slice = bytes.get(*pos..*pos + len).ok_or_else(repr_invalid)?;
            *pos += len;
            let text = core::str::from_utf8(slice).map_err(|_| repr_invalid())?;
            let nfc: String = text.nfc().collect();
            if nfc != text {
                return Err(repr_non_canonical());
            }
            Ok(PactiumCborValue::Text(nfc))
        }
        4 => {
            let len = usize::try_from(val).map_err(|_| repr_invalid())?;
            let mut items = Vec::with_capacity(len.min(1024));
            for _ in 0..len {
                items.push(decode_cbor_inner(bytes, pos, depth + 1)?);
            }
            Ok(PactiumCborValue::Array(items))
        }
        5 => {
            let len = usize::try_from(val).map_err(|_| repr_invalid())?;
            let mut map = BTreeMap::new();
            let mut prev_key_encoded: Option<&[u8]> = None;
            for _ in 0..len {
                let key_start = *pos;
                let PactiumCborValue::Text(key) = decode_cbor_inner(bytes, pos, depth + 1)? else {
                    return Err(repr_invalid());
                };
                let key_encoded = &bytes[key_start..*pos];
                if let Some(prev) = prev_key_encoded {
                    let ord = prev
                        .len()
                        .cmp(&key_encoded.len())
                        .then_with(|| prev.cmp(key_encoded));
                    if ord != core::cmp::Ordering::Less {
                        return Err(repr_non_canonical());
                    }
                }
                prev_key_encoded = Some(key_encoded);
                let value = decode_cbor_inner(bytes, pos, depth + 1)?;
                if map.insert(key, value).is_some() {
                    return Err(repr_non_canonical());
                }
            }
            Ok(PactiumCborValue::Map(map))
        }
        _ => Err(repr_non_canonical()),
    }
}

// ============================================================================
// 3. Domain-Separated Hashing & Content IDs
// ============================================================================

/// Maps Pactium short domain keys to `HASH_DOMAINS` identifiers.
fn resolve_hash_domain(domain: &str) -> String {
    match domain {
        "block" => "pactium.v1.block".to_owned(),
        "append.condition" => "pactium.v1.append.condition".to_owned(),
        "blind.commit" => "pactium.v1.blind.commit".to_owned(),
        "blind.token" => "pactium.v1.blind.token".to_owned(),
        "checkpoint.node" => "pactium.v1.checkpoint.node".to_owned(),
        "dag.merge" => "pactium.v1.dag.merge".to_owned(),
        "index.boundary" => "pactium.v1.index.boundary".to_owned(),
        "index.leaf" => "pactium.v1.index.leaf".to_owned(),
        "index.node" => "pactium.v1.index.node".to_owned(),
        "ledger.consistency" => "pactium.v1.ledger.consistency".to_owned(),
        "ledger.event-id" => "pactium.v1.ledger.event-id".to_owned(),
        "ledger.head.signing" => "pactium.v1.ledger.head.signing".to_owned(),
        "mpc.shamir.secret" => "pactium.v1.mpc.shamir.secret".to_owned(),
        "mpc.shamir.share" => "pactium.v1.mpc.shamir.share".to_owned(),
        "operation.intent" => "pactium.v1.operation.intent".to_owned(),
        "operation.outcome" => "pactium.v1.operation.outcome".to_owned(),
        "operation.receipt" => "pactium.v1.operation.receipt".to_owned(),
        "operation.receipt.change" => "pactium.v1.operation.receipt.change".to_owned(),
        "operation.receipt.result" => "pactium.v1.operation.receipt.result".to_owned(),
        "operation.subject" => "pactium.v1.operation.subject".to_owned(),
        "proof.bundle" => "pactium.v1.proof.bundle".to_owned(),
        "proof.envelope" => "pactium.v1.proof.envelope".to_owned(),
        "proof.extension" => "pactium.v1.proof.extension".to_owned(),
        "snapshot.delta" => "pactium.v1.snapshot.delta".to_owned(),
        "snapshot.transition" => "pactium.v1.snapshot.transition".to_owned(),
        "state.commit" => "pactium.v1.state.commit".to_owned(),
        "verifier.manifest" => "pactium.v1.verifier.manifest".to_owned(),
        "workspace.projection" => "pactium.v1.workspace.projection".to_owned(),
        other => other.to_owned(),
    }
}

/// Computes `protocolHash(domain, value) = "sha256:" + hex(SHA256("pactium.v1:<sep>\0" || JCS(value)))`.
pub fn protocol_hash(domain: &str, value: &Value) -> Result<String, Error> {
    let canonical = canonicalize_jcs(value)?;
    let separator = resolve_hash_domain(domain);
    let mut input =
        Vec::with_capacity(PACTIUM_PROTOCOL.len() + 1 + separator.len() + 1 + canonical.len());
    input.extend_from_slice(PACTIUM_PROTOCOL.as_bytes());
    input.push(b':');
    input.extend_from_slice(separator.as_bytes());
    input.push(0);
    input.extend_from_slice(canonical.as_bytes());
    Ok(format!(
        "sha256:{}",
        encode_hex(&RustCryptoProvider.sha256(&input))
    ))
}

/// Computes `cidForBytes(bytes) = "cid:sha256:" + hex(SHA256(bytes))`.
#[must_use]
pub fn cid_for_bytes(bytes: &[u8]) -> String {
    format!(
        "cid:sha256:{}",
        encode_hex(&RustCryptoProvider.sha256(bytes))
    )
}

/// Parses a `"sha256:<64-hex>"` string into its raw 32-byte digest.
pub fn parse_sha256_prefixed(hash: &str) -> Result<[u8; 32], Error> {
    let hex = hash
        .strip_prefix("sha256:")
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    decode_hex_32(hex)
}

/// Parses a `"cid:sha256:<64-hex>"` string into its raw 32-byte digest.
pub fn parse_cid_sha256(cid: &str) -> Result<[u8; 32], Error> {
    let hex = cid
        .strip_prefix("cid:sha256:")
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    decode_hex_32(hex)
}

// ============================================================================
// 4. RFC 6962 Transparency-Log Merkle Trees, Inclusion & Consistency Proofs
// ============================================================================

/// RFC 6962 empty tree hash: `"sha256:" + hex(SHA256(""))`.
#[must_use]
pub fn empty_tree_hash() -> String {
    format!("sha256:{}", encode_hex(&RustCryptoProvider.sha256(b"")))
}

/// RFC 6962 leaf hash over canonical JCS JSON value: `"sha256:" + hex(SHA256(0x00 || JCS(leaf)))`.
pub fn rfc6962_leaf_hash_value(leaf: &Value) -> Result<String, Error> {
    let canonical = canonicalize_jcs(leaf)?;
    let mut input = Vec::with_capacity(1 + canonical.len());
    input.push(MERKLE_LEAF_PREFIX);
    input.extend_from_slice(canonical.as_bytes());
    Ok(format!(
        "sha256:{}",
        encode_hex(&RustCryptoProvider.sha256(&input))
    ))
}

/// RFC 6962 internal node hash: `"sha256:" + hex(SHA256(0x01 || raw32(left) || raw32(right)))`.
pub fn rfc6962_node_hash(left: &str, right: &str) -> Result<String, Error> {
    let l = parse_sha256_prefixed(left)?;
    let r = parse_sha256_prefixed(right)?;
    let mut input = [0_u8; 65];
    input[0] = MERKLE_NODE_PREFIX;
    input[1..33].copy_from_slice(&l);
    input[33..65].copy_from_slice(&r);
    Ok(format!(
        "sha256:{}",
        encode_hex(&RustCryptoProvider.sha256(&input))
    ))
}

const fn largest_power_of_two_less_than(value: usize) -> usize {
    let mut k = 1;
    while k * 2 < value {
        k *= 2;
    }
    k
}

/// Computes the RFC 6962 Merkle Tree Head root hash from `sha256:<hex>` leaf hashes.
pub fn compute_rfc6962_merkle_root(leaf_hashes: &[String]) -> Result<String, Error> {
    if leaf_hashes.is_empty() {
        return Ok(empty_tree_hash());
    }
    if leaf_hashes.len() == 1 {
        parse_sha256_prefixed(&leaf_hashes[0])?;
        return Ok(leaf_hashes[0].clone());
    }
    let k = largest_power_of_two_less_than(leaf_hashes.len());
    let left = compute_rfc6962_merkle_root(&leaf_hashes[..k])?;
    let right = compute_rfc6962_merkle_root(&leaf_hashes[k..])?;
    rfc6962_node_hash(&left, &right)
}

/// Pactium RFC 6962 ledger inclusion proof (`ledger.inclusion.audit-path`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PactiumInclusionProof {
    pub protocol: String,
    pub proof_type: String,
    pub index: usize,
    pub tree_size: usize,
    pub leaf_hash: String,
    pub root_hash: String,
    pub audit_path: Vec<String>,
}

/// Verifies an RFC 6962 [`PactiumInclusionProof`] (optionally against an
/// explicit expected `head_size` / `expected_root` and/or canonical `leaf`).
pub fn verify_rfc6962_inclusion_proof(
    proof: &PactiumInclusionProof,
    expected_tree_size: Option<usize>,
    expected_root: Option<&str>,
    leaf: Option<&Value>,
) -> Result<(), Error> {
    if proof.protocol != PACTIUM_PROTOCOL || proof.proof_type != PROOF_TYPE_LEDGER_INCLUSION {
        return Err(validation(ErrorCode::UnknownProfile));
    }
    if proof.tree_size == 0 || proof.index >= proof.tree_size {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    if let Some(size) = expected_tree_size
        && size != proof.tree_size
    {
        return Err(validation(ErrorCode::DigestMismatch));
    }
    let target_root = expected_root.unwrap_or(&proof.root_hash);
    parse_sha256_prefixed(target_root)?;
    parse_sha256_prefixed(&proof.leaf_hash)?;

    if let Some(leaf_val) = leaf {
        let computed = rfc6962_leaf_hash_value(leaf_val)?;
        if computed != proof.leaf_hash {
            return Err(validation(ErrorCode::DigestMismatch));
        }
    }

    let mut fn_idx = proof.index;
    let mut sn = proof.tree_size - 1;
    let mut r = proof.leaf_hash.clone();
    let mut path_idx = 0_usize;

    while sn != 0 {
        let sibling = proof
            .audit_path
            .get(path_idx)
            .ok_or_else(|| validation(ErrorCode::DigestMismatch))?;
        path_idx += 1;
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = rfc6962_node_hash(sibling, &r)?;
            while fn_idx != 0 && (fn_idx & 1) == 0 {
                fn_idx /= 2;
                sn /= 2;
            }
        } else {
            r = rfc6962_node_hash(&r, sibling)?;
        }
        fn_idx /= 2;
        sn /= 2;
    }

    if path_idx != proof.audit_path.len() || r != target_root {
        return Err(validation(ErrorCode::DigestMismatch));
    }
    Ok(())
}

/// Pactium RFC 6962 ledger consistency proof (`ledger.consistency.audit-path`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PactiumConsistencyProof {
    pub protocol: String,
    pub proof_type: String,
    pub first_size: usize,
    pub second_size: usize,
    pub first_root_hash: String,
    pub second_root_hash: String,
    pub consistency_path: Vec<String>,
}

/// Verifies an RFC 6962 [`PactiumConsistencyProof`] proving `first_root_hash`
/// (tree size `first_size`) is a strict prefix of `second_root_hash` (`second_size`).
pub fn verify_rfc6962_consistency_proof(
    proof: &PactiumConsistencyProof,
    expected_old: Option<(usize, &str)>,
    expected_new: Option<(usize, &str)>,
) -> Result<(), Error> {
    if proof.protocol != PACTIUM_PROTOCOL || proof.proof_type != PROOF_TYPE_LEDGER_CONSISTENCY {
        return Err(validation(ErrorCode::UnknownProfile));
    }
    if let Some((size, root)) = expected_old
        && (size != proof.first_size || root != proof.first_root_hash)
    {
        return Err(validation(ErrorCode::DigestMismatch));
    }
    if let Some((size, root)) = expected_new
        && (size != proof.second_size || root != proof.second_root_hash)
    {
        return Err(validation(ErrorCode::DigestMismatch));
    }
    if proof.first_size > proof.second_size {
        return Err(validation(ErrorCode::StateRollback));
    }
    parse_sha256_prefixed(&proof.first_root_hash)?;
    parse_sha256_prefixed(&proof.second_root_hash)?;

    if proof.first_size == 0 {
        return if proof.first_root_hash == empty_tree_hash() && proof.consistency_path.is_empty() {
            Ok(())
        } else {
            Err(validation(ErrorCode::DigestMismatch))
        };
    }
    if proof.first_size == proof.second_size {
        return if proof.first_root_hash == proof.second_root_hash
            && proof.consistency_path.is_empty()
        {
            Ok(())
        } else {
            Err(validation(ErrorCode::DigestMismatch))
        };
    }
    if proof.consistency_path.is_empty() {
        return Err(validation(ErrorCode::DigestMismatch));
    }

    let is_pow2 = (proof.first_size & (proof.first_size - 1)) == 0;
    let mut nodes: Vec<&str> = Vec::with_capacity(proof.consistency_path.len() + 1);
    if is_pow2 {
        nodes.push(&proof.first_root_hash);
    }
    for h in &proof.consistency_path {
        parse_sha256_prefixed(h)?;
        nodes.push(h);
    }

    let mut fn_idx = proof.first_size - 1;
    let mut sn = proof.second_size - 1;
    while (fn_idx & 1) == 1 {
        fn_idx /= 2;
        sn /= 2;
    }

    let mut fr = nodes[0].to_owned();
    let mut sr = nodes[0].to_owned();
    for &c in &nodes[1..] {
        if sn == 0 {
            return Err(validation(ErrorCode::DigestMismatch));
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            fr = rfc6962_node_hash(c, &fr)?;
            sr = rfc6962_node_hash(c, &sr)?;
            while fn_idx != 0 && (fn_idx & 1) == 0 {
                fn_idx /= 2;
                sn /= 2;
            }
        } else {
            sr = rfc6962_node_hash(&sr, c)?;
        }
        fn_idx /= 2;
        sn /= 2;
    }

    if sn == 0 && fr == proof.first_root_hash && sr == proof.second_root_hash {
        Ok(())
    } else {
        Err(validation(ErrorCode::DigestMismatch))
    }
}

// ============================================================================
// 5. Post-Quantum ML-DSA-87 SignedEnvelope, SignedReceipt & Quorum Verification
// ============================================================================

/// One signature entry inside a Pactium v1 envelope.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvelopeSignature {
    pub alg: String,
    pub key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey: Option<String>,
    pub sig: String,
}

/// Wrapped-core envelope convenience struct used by `cordinary-client` snapshots.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedEnvelope {
    pub v: u64,
    pub crypto_suite: String,
    pub domain: String,
    pub core: Value,
    pub signatures: Vec<EnvelopeSignature>,
}

/// Trusted signer record for Pactium v1 quorum verification (`signed-envelope.json`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PactiumTrustedSigner {
    pub key_id: String,
    pub roles: Vec<String>,
    pub pubkey_raw: Vec<u8>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
}

/// Pactium v1 quorum policy mode.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PactiumQuorumMode {
    Single,
    Roles {
        min_signers: usize,
        required_roles: Vec<String>,
    },
    Threshold {
        min_signers: usize,
    },
}

/// Builds the exact Pactium signing input `UTF-8("<domain>\0" + JCS(core))`.
pub fn envelope_signing_input(domain: &str, core: &Value) -> Result<Vec<u8>, Error> {
    if domain.is_empty() || domain.contains('\0') {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    let canonical = canonicalize_jcs(core)?;
    let mut input = Vec::with_capacity(domain.len() + 1 + canonical.len());
    input.extend_from_slice(domain.as_bytes());
    input.push(0);
    input.extend_from_slice(canonical.as_bytes());
    Ok(input)
}

/// Verifies a Pactium v1 **flat JSON envelope** (as defined in `vectors/v1/signed-envelope.json`
/// and `snapshot-proof.json`, where `signatures` is a sibling property alongside `v`,
/// `cryptoSuite`, and the domain payload fields).
pub fn verify_pactium_flat_envelope(
    envelope_json: &Value,
    domain: &str,
    trusted_signers: &[PactiumTrustedSigner],
    mode: &PactiumQuorumMode,
    now_iso: Option<&str>,
) -> Result<Vec<String>, Error> {
    let obj = envelope_json
        .as_object()
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    if obj.get("v").and_then(Value::as_u64) != Some(PACTIUM_ENVELOPE_VERSION)
        || obj.get("cryptoSuite").and_then(Value::as_str) != Some(PACTIUM_CRYPTO_SUITE)
    {
        return Err(validation(ErrorCode::UnknownProfile));
    }

    let sigs_val = obj
        .get("signatures")
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    let signatures: Vec<EnvelopeSignature> = serde_json::from_value(sigs_val.clone())
        .map_err(|_| validation(ErrorCode::InvalidRepresentation))?;
    if signatures.is_empty() || signatures.len() > MAX_ENVELOPE_SIGNATURES {
        return Err(validation(ErrorCode::BoundExceeded));
    }

    let mut core_map = obj.clone();
    core_map.remove("signatures");
    let core_val = Value::Object(core_map);
    let signing_input = envelope_signing_input(domain, &core_val)?;

    let mut seen = BTreeSet::new();
    let mut verified_keys = Vec::with_capacity(signatures.len());
    let mut satisfied_roles = BTreeSet::new();

    for entry in &signatures {
        if entry.alg != PACTIUM_ALG_ML_DSA_87 {
            return Err(validation(ErrorCode::UnknownProfile));
        }
        if entry.key_id.is_empty() || !seen.insert((entry.alg.as_str(), entry.key_id.as_str())) {
            return Err(validation(ErrorCode::Replay));
        }
        let Some(signer) = trusted_signers.iter().find(|s| s.key_id == entry.key_id) else {
            return Err(Error::terminal(
                ErrorCode::AuthorizationFailed,
                Stage::Validation,
            ));
        };
        if let Some(embedded_pk) = &entry.pubkey {
            let decoded = decode_base64(embedded_pk)?;
            if decoded != signer.pubkey_raw {
                return Err(Error::terminal(
                    ErrorCode::AuthenticationFailed,
                    Stage::Validation,
                ));
            }
        }
        if let Some(now) = now_iso {
            if let Some(vf) = &signer.valid_from
                && now < vf.as_str()
            {
                return Err(Error::terminal(
                    ErrorCode::AuthorizationFailed,
                    Stage::Validation,
                ));
            }
            if let Some(vt) = &signer.valid_to
                && now > vt.as_str()
            {
                return Err(Error::terminal(
                    ErrorCode::AuthorizationFailed,
                    Stage::Validation,
                ));
            }
        }
        let sig_bytes = decode_sig_bytes(&entry.sig)?;
        RustCryptoProvider.ml_dsa_87_verify(&signer.pubkey_raw, &signing_input, &sig_bytes)?;
        verified_keys.push(entry.key_id.clone());
        for role in &signer.roles {
            satisfied_roles.insert(role.clone());
        }
    }

    match mode {
        PactiumQuorumMode::Single => {
            if verified_keys.is_empty() {
                return Err(Error::terminal(
                    ErrorCode::AuthorizationFailed,
                    Stage::Validation,
                ));
            }
        }
        PactiumQuorumMode::Threshold { min_signers } => {
            if verified_keys.len() < *min_signers {
                return Err(Error::terminal(
                    ErrorCode::AuthorizationFailed,
                    Stage::Validation,
                ));
            }
        }
        PactiumQuorumMode::Roles {
            min_signers,
            required_roles,
        } => {
            if verified_keys.len() < *min_signers {
                return Err(Error::terminal(
                    ErrorCode::AuthorizationFailed,
                    Stage::Validation,
                ));
            }
            for req in required_roles {
                if !satisfied_roles.contains(req) {
                    return Err(Error::terminal(
                        ErrorCode::AuthorizationFailed,
                        Stage::Validation,
                    ));
                }
            }
        }
    }

    Ok(verified_keys)
}

/// Verifies a Pactium v1 flat `SignedReceipt` JSON envelope including its
/// `issuedAt <= now_iso <= expiresAt` time window.
pub fn verify_pactium_flat_receipt(
    receipt_json: &Value,
    trusted_signers: &[PactiumTrustedSigner],
    mode: &PactiumQuorumMode,
    now_iso: &str,
) -> Result<Vec<String>, Error> {
    let signers = verify_pactium_flat_envelope(
        receipt_json,
        ENVELOPE_DOMAIN_RECEIPT,
        trusted_signers,
        mode,
        Some(now_iso),
    )?;
    let obj = receipt_json
        .as_object()
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    let issued_at = obj
        .get("issuedAt")
        .and_then(Value::as_str)
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    let expires_at = obj
        .get("expiresAt")
        .and_then(Value::as_str)
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    if expires_at < issued_at || now_iso < issued_at || now_iso > expires_at {
        return Err(Error::terminal(
            ErrorCode::AuthorizationFailed,
            Stage::Validation,
        ));
    }
    Ok(signers)
}

/// Signs `core` under `domain` with `1..=MAX_ENVELOPE_SIGNATURES` ML-DSA-87 signers `(key_id, seed_32b)`.
pub fn sign_envelope(
    domain: &str,
    core: Value,
    signers: &[(&str, &[u8; 32])],
) -> Result<SignedEnvelope, Error> {
    if signers.is_empty() || signers.len() > MAX_ENVELOPE_SIGNATURES {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    let input = envelope_signing_input(domain, &core)?;
    let mut seen = BTreeSet::new();
    let mut signatures = Vec::with_capacity(signers.len());
    for &(key_id, seed) in signers {
        if key_id.is_empty() || !seen.insert(key_id) {
            return Err(validation(ErrorCode::InvalidRepresentation));
        }
        let pubkey_raw = RustCryptoProvider.ml_dsa_87_public(seed);
        let raw_sig = RustCryptoProvider.ml_dsa_87_sign(seed, &input);
        signatures.push(EnvelopeSignature {
            alg: PACTIUM_ALG_ML_DSA_87.to_owned(),
            key_id: key_id.to_owned(),
            pubkey: Some(encode_standard_base64(&pubkey_raw)),
            sig: encode_standard_base64(&raw_sig),
        });
    }
    Ok(SignedEnvelope {
        v: PACTIUM_ENVELOPE_VERSION,
        crypto_suite: PACTIUM_CRYPTO_SUITE.to_owned(),
        domain: domain.to_owned(),
        core,
        signatures,
    })
}

/// Verifies a [`SignedEnvelope`] against `key_resolver` and `min_signers`.
pub fn verify_signed_envelope(
    envelope: &SignedEnvelope,
    key_resolver: &KeyResolver<'_>,
    min_signers: usize,
) -> Result<Vec<String>, Error> {
    if envelope.v != PACTIUM_ENVELOPE_VERSION || envelope.crypto_suite != PACTIUM_CRYPTO_SUITE {
        return Err(validation(ErrorCode::UnknownProfile));
    }
    if envelope.signatures.is_empty()
        || envelope.signatures.len() > MAX_ENVELOPE_SIGNATURES
        || min_signers == 0
    {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    let input = envelope_signing_input(&envelope.domain, &envelope.core)?;
    let mut seen = BTreeSet::new();
    let mut verified_keys = Vec::with_capacity(envelope.signatures.len());

    for entry in &envelope.signatures {
        if entry.alg != PACTIUM_ALG_ML_DSA_87 {
            return Err(validation(ErrorCode::UnknownProfile));
        }
        if entry.key_id.is_empty() || !seen.insert((entry.alg.as_str(), entry.key_id.as_str())) {
            return Err(validation(ErrorCode::Replay));
        }
        let Some(public_key) = key_resolver(&entry.key_id) else {
            return Err(Error::terminal(
                ErrorCode::AuthorizationFailed,
                Stage::Validation,
            ));
        };
        let sig_bytes = decode_sig_bytes(&entry.sig)?;
        RustCryptoProvider.ml_dsa_87_verify(&public_key, &input, &sig_bytes)?;
        verified_keys.push(entry.key_id.clone());
    }

    if verified_keys.len() < min_signers {
        return Err(Error::terminal(
            ErrorCode::AuthorizationFailed,
            Stage::Validation,
        ));
    }
    Ok(verified_keys)
}

/// Signer entry inside a rotated quorum policy carried by
/// `pactium.v1.epoch-transition` or `pactium.v1.room-config`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EpochTransitionQuorumSigner {
    pub key_id: String,
    pub pubkey_hex: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
}

/// Quorum policy carried by `pactium.v1.epoch-transition` or
/// `pactium.v1.room-config` envelopes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EpochTransitionQuorumPolicy {
    pub min_signers: usize,
    pub eligible_signers: Vec<EpochTransitionQuorumSigner>,
}

/// Computes the public SHA-256 commitment (`sha256:<64-hex>`) of a 32-byte
/// epoch write-token HMAC key so public `pactium.v1.epoch-transition`
/// envelopes never expose the raw secret key (`P0-01`).
#[must_use]
pub fn hash_write_token_key(key: &[u8; 32]) -> String {
    format!("sha256:{}", encode_hex(&RustCryptoProvider.sha256(key)))
}

fn validate_write_token_key_hash(hash: &str) -> Result<[u8; 32], Error> {
    let bytes = parse_sha256_prefixed(hash)?;
    let zero_hash = RustCryptoProvider.sha256(&[0_u8; 32]);
    if bytes == zero_hash {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    Ok(bytes)
}

/// Canonical payload for `pactium.v1.epoch-transition` signed by the
/// `prev_epoch` quorum. Commits `next_write_token_key_hash` (never raw
/// `next_write_token_key_hex`) so revoked peers and station bearers never
/// recover the rotated epoch's write-auth key from public envelopes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EpochTransitionPayload {
    pub room_id: String,
    pub prev_epoch: u64,
    pub next_epoch: u64,
    pub next_write_token_key_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_tree_root_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_quorum_policy: Option<EpochTransitionQuorumPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_bundle_cid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_cid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_hashes: Option<Vec<String>>,
}

/// Canonical payload for `pactium.v1.room-config` authorizing initial or
/// updated room configuration on a BadTower station.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoomConfigPayload {
    pub room_id: String,
    pub prev_epoch: u64,
    pub next_epoch: u64,
    pub write_token_key_hex: String,
    pub quorum_policy: EpochTransitionQuorumPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_root_hex: Option<String>,
}

fn validate_quorum_policy_spec(policy: &EpochTransitionQuorumPolicy) -> Result<(), Error> {
    if policy.eligible_signers.is_empty()
        || policy.eligible_signers.len() > MAX_ENVELOPE_SIGNATURES
        || policy.min_signers == 0
        || policy.min_signers > policy.eligible_signers.len()
    {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    let mut seen = BTreeSet::new();
    for signer in &policy.eligible_signers {
        if signer.key_id.is_empty() || !seen.insert(signer.key_id.as_str()) {
            return Err(validation(ErrorCode::InvalidRepresentation));
        }
        let pk = decode_hex(&signer.pubkey_hex)?;
        if pk.len() != crate::provider::ML_DSA_87_PUBLIC_KEY_BYTES {
            return Err(validation(ErrorCode::InvalidRepresentation));
        }
    }
    Ok(())
}

fn validate_non_zero_hex32(hex: &str) -> Result<[u8; 32], Error> {
    let bytes = decode_hex_32(hex)?;
    if bytes == [0_u8; 32] {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    Ok(bytes)
}

fn verify_wrapped_or_flat_domain_envelope(
    envelope_json: &Value,
    expected_domain: &str,
    key_resolver: &KeyResolver<'_>,
    min_signers: usize,
) -> Result<Value, Error> {
    if min_signers == 0 {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    let obj = envelope_json
        .as_object()
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    if obj.contains_key("nextWriteTokenKeyHex") || obj.contains_key("writeTokenKeyHex") {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    if obj.contains_key("core") {
        let wrapped: SignedEnvelope = serde_json::from_value(envelope_json.clone())
            .map_err(|_| validation(ErrorCode::InvalidRepresentation))?;
        if wrapped.domain != expected_domain {
            return Err(validation(ErrorCode::UnknownProfile));
        }
        verify_signed_envelope(&wrapped, key_resolver, min_signers)?;
        return Ok(wrapped.core);
    }

    if obj.get("v").and_then(Value::as_u64) != Some(PACTIUM_ENVELOPE_VERSION)
        || obj.get("cryptoSuite").and_then(Value::as_str) != Some(PACTIUM_CRYPTO_SUITE)
    {
        return Err(validation(ErrorCode::UnknownProfile));
    }
    if let Some(domain) = obj.get("domain").and_then(Value::as_str)
        && domain != expected_domain
    {
        return Err(validation(ErrorCode::UnknownProfile));
    }
    let sigs_val = obj
        .get("signatures")
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    let signatures: Vec<EnvelopeSignature> = serde_json::from_value(sigs_val.clone())
        .map_err(|_| validation(ErrorCode::InvalidRepresentation))?;
    if signatures.is_empty() || signatures.len() > MAX_ENVELOPE_SIGNATURES {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    let mut core_map = obj.clone();
    core_map.remove("signatures");
    let core_val = Value::Object(core_map);
    let signing_input = envelope_signing_input(expected_domain, &core_val)?;

    let mut seen = BTreeSet::new();
    let mut verified = 0_usize;
    for entry in &signatures {
        if entry.alg != PACTIUM_ALG_ML_DSA_87 {
            return Err(validation(ErrorCode::UnknownProfile));
        }
        if entry.key_id.is_empty() || !seen.insert((entry.alg.as_str(), entry.key_id.as_str())) {
            return Err(validation(ErrorCode::Replay));
        }
        let Some(public_key) = key_resolver(&entry.key_id) else {
            return Err(Error::terminal(
                ErrorCode::AuthorizationFailed,
                Stage::Validation,
            ));
        };
        let sig_bytes = decode_sig_bytes(&entry.sig)?;
        RustCryptoProvider.ml_dsa_87_verify(&public_key, &signing_input, &sig_bytes)?;
        verified += 1;
    }
    if verified < min_signers {
        return Err(Error::terminal(
            ErrorCode::AuthorizationFailed,
            Stage::Validation,
        ));
    }
    Ok(core_val)
}

/// Signs a canonical `pactium.v1.epoch-transition` envelope under `prev_epoch`
/// quorum signers.
pub fn sign_epoch_transition_envelope(
    payload: &EpochTransitionPayload,
    signers: &[(&str, &[u8; 32])],
) -> Result<SignedEnvelope, Error> {
    decode_hex_32(&payload.room_id)?;
    let expected_next = payload
        .prev_epoch
        .checked_add(1)
        .ok_or_else(|| validation(ErrorCode::CounterOverflow))?;
    if payload.next_epoch != expected_next {
        return Err(validation(ErrorCode::InvalidTransition));
    }
    validate_write_token_key_hash(&payload.next_write_token_key_hash)?;
    if let Some(tree_root) = &payload.next_tree_root_hex {
        decode_hex_32(tree_root)?;
    }
    if let Some(policy) = &payload.next_quorum_policy {
        validate_quorum_policy_spec(policy)?;
    }
    let core =
        serde_json::to_value(payload).map_err(|_| validation(ErrorCode::InvalidRepresentation))?;
    sign_envelope(ENVELOPE_DOMAIN_EPOCH_TRANSITION, core, signers)
}

/// Verifies a `pactium.v1.epoch-transition` envelope (wrapped or flat) against
/// the `prev_epoch` quorum policy, binding `room_id`, `prev_epoch`,
/// `next_epoch == prev_epoch + 1`, non-zero `next_write_token_key_hash`, and
/// optional rotated `next_quorum_policy`. Rejects any envelope exposing raw
/// `nextWriteTokenKeyHex` / `writeTokenKeyHex` (`P0-01`).
pub fn verify_epoch_transition_envelope(
    envelope_json: &Value,
    expected_room_id: &[u8; 32],
    expected_prev_epoch: u64,
    key_resolver: &KeyResolver<'_>,
    min_signers: usize,
) -> Result<EpochTransitionPayload, Error> {
    let core = verify_wrapped_or_flat_domain_envelope(
        envelope_json,
        ENVELOPE_DOMAIN_EPOCH_TRANSITION,
        key_resolver,
        min_signers,
    )?;
    if let Some(core_obj) = core.as_object()
        && (core_obj.contains_key("nextWriteTokenKeyHex")
            || core_obj.contains_key("writeTokenKeyHex"))
    {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    let payload: EpochTransitionPayload =
        serde_json::from_value(core).map_err(|_| validation(ErrorCode::InvalidRepresentation))?;
    let expected_room_hex = encode_hex(expected_room_id);
    let expected_next_epoch = expected_prev_epoch
        .checked_add(1)
        .ok_or_else(|| validation(ErrorCode::CounterOverflow))?;
    if payload.room_id != expected_room_hex
        || payload.prev_epoch != expected_prev_epoch
        || payload.next_epoch != expected_next_epoch
    {
        return Err(validation(ErrorCode::InvalidTransition));
    }
    validate_write_token_key_hash(&payload.next_write_token_key_hash)?;
    if let Some(tree_root) = &payload.next_tree_root_hex {
        decode_hex_32(tree_root)?;
    }
    if let Some(policy) = &payload.next_quorum_policy {
        validate_quorum_policy_spec(policy)?;
    }
    Ok(payload)
}

/// Signs a canonical `pactium.v1.room-config` envelope authorizing room setup
/// or policy update on a BadTower station.
pub fn sign_room_config_envelope(
    payload: &RoomConfigPayload,
    signers: &[(&str, &[u8; 32])],
) -> Result<SignedEnvelope, Error> {
    decode_hex_32(&payload.room_id)?;
    validate_non_zero_hex32(&payload.write_token_key_hex)?;
    validate_quorum_policy_spec(&payload.quorum_policy)?;
    if let Some(sr) = &payload.state_root_hex {
        decode_hex_32(sr)?;
    }
    let core =
        serde_json::to_value(payload).map_err(|_| validation(ErrorCode::InvalidRepresentation))?;
    sign_envelope(ENVELOPE_DOMAIN_ROOM_CONFIG, core, signers)
}

/// Verifies a `pactium.v1.room-config` envelope (wrapped or flat) against the
/// authorizing quorum policy.
pub fn verify_room_config_envelope(
    envelope_json: &Value,
    expected_room_id: &[u8; 32],
    expected_prev_epoch: Option<u64>,
    key_resolver: &KeyResolver<'_>,
    min_signers: usize,
) -> Result<RoomConfigPayload, Error> {
    let core = verify_wrapped_or_flat_domain_envelope(
        envelope_json,
        ENVELOPE_DOMAIN_ROOM_CONFIG,
        key_resolver,
        min_signers,
    )?;
    let payload: RoomConfigPayload =
        serde_json::from_value(core).map_err(|_| validation(ErrorCode::InvalidRepresentation))?;
    if payload.room_id != encode_hex(expected_room_id) {
        return Err(validation(ErrorCode::ContentIdentityMismatch));
    }
    if let Some(prev) = expected_prev_epoch {
        let allowed_next = prev
            .checked_add(1)
            .ok_or_else(|| validation(ErrorCode::CounterOverflow))?;
        if payload.prev_epoch != prev
            || (payload.next_epoch != prev && payload.next_epoch != allowed_next)
        {
            return Err(validation(ErrorCode::InvalidTransition));
        }
    }
    validate_non_zero_hex32(&payload.write_token_key_hex)?;
    validate_quorum_policy_spec(&payload.quorum_policy)?;
    if let Some(sr) = &payload.state_root_hex {
        decode_hex_32(sr)?;
    }
    Ok(payload)
}

// ============================================================================
// 6. Pactium Epoch Blind Write Tokens & Verifiable Shamir Share Proofs
// ============================================================================

/// Pactium v1 epoch blind write token (`mpc-shamir-and-blind-token.json`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PactiumBlindWriteToken {
    pub v: u64,
    pub ledger_id: String,
    pub epoch: u64,
    pub state_root: String,
    pub payload_cid: String,
    pub nonce: String,
    pub mac: String,
}

/// Derives the 32-byte `epochAuthKey` from `epoch_secret`, `ledger_id`, and `epoch`:
/// `HKDF-SHA256(ikm = epochSecret, salt = "pactium.v1.blind-token.salt", info = "pactium.v1.blind-token.key\0<ledgerId>\0<epoch>", len = 32)`.
pub fn derive_pactium_epoch_auth_key(
    epoch_secret: &[u8],
    ledger_id: &str,
    epoch: u64,
) -> Result<[u8; 32], Error> {
    if epoch_secret.len() < 16 || ledger_id.is_empty() {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    let info = format!("pactium.v1.blind-token.key\0{ledger_id}\0{epoch}");
    let mut out = [0_u8; 32];
    RustCryptoProvider.hkdf_sha256(
        BLIND_TOKEN_KEY_SALT,
        epoch_secret,
        info.as_bytes(),
        &mut out,
    )?;
    Ok(out)
}

/// Derives a [`PactiumBlindWriteToken`] bound to `(ledgerId, epoch, stateRoot, payloadCid, nonce)`.
pub fn derive_pactium_blind_token(
    epoch_auth_key: &[u8; 32],
    ledger_id: &str,
    epoch: u64,
    state_root: &str,
    payload_cid: &str,
    nonce: &str,
) -> Result<PactiumBlindWriteToken, Error> {
    if ledger_id.is_empty() || state_root.is_empty() {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    let body = serde_json::json!({
        "epoch": epoch,
        "ledgerId": ledger_id,
        "nonce": nonce,
        "payloadCid": payload_cid,
        "stateRoot": state_root,
    });
    let canonical = canonicalize_jcs(&body)?;
    let mut input = Vec::with_capacity(BLIND_TOKEN_DOMAIN.len() + canonical.len());
    input.extend_from_slice(BLIND_TOKEN_DOMAIN.as_bytes());
    input.extend_from_slice(canonical.as_bytes());
    let mac_bytes = RustCryptoProvider.hmac_sha256(epoch_auth_key, &input)?;
    Ok(PactiumBlindWriteToken {
        v: PACTIUM_ENVELOPE_VERSION,
        ledger_id: ledger_id.to_owned(),
        epoch,
        state_root: state_root.to_owned(),
        payload_cid: payload_cid.to_owned(),
        nonce: nonce.to_owned(),
        mac: encode_hex(&mac_bytes),
    })
}

/// Constant-time verification of a [`PactiumBlindWriteToken`].
pub fn verify_pactium_blind_token(
    token: &PactiumBlindWriteToken,
    epoch_auth_key: &[u8; 32],
    expected_ledger_id: &str,
    expected_epoch: u64,
    expected_state_root: Option<&str>,
    expected_payload_cid: Option<&str>,
) -> Result<(), Error> {
    if token.v != PACTIUM_ENVELOPE_VERSION
        || token.ledger_id != expected_ledger_id
        || token.epoch != expected_epoch
    {
        return Err(Error::terminal(
            ErrorCode::AuthorizationFailed,
            Stage::Validation,
        ));
    }
    if let Some(sr) = expected_state_root
        && token.state_root != sr
    {
        return Err(Error::terminal(
            ErrorCode::AuthorizationFailed,
            Stage::Validation,
        ));
    }
    if let Some(cid) = expected_payload_cid
        && token.payload_cid != cid
    {
        return Err(Error::terminal(
            ErrorCode::AuthorizationFailed,
            Stage::Validation,
        ));
    }
    let candidate = decode_hex_32(&token.mac)?;
    let body = serde_json::json!({
        "epoch": token.epoch,
        "ledgerId": token.ledger_id,
        "nonce": token.nonce,
        "payloadCid": token.payload_cid,
        "stateRoot": token.state_root,
    });
    let canonical = canonicalize_jcs(&body)?;
    let mut input = Vec::with_capacity(BLIND_TOKEN_DOMAIN.len() + canonical.len());
    input.extend_from_slice(BLIND_TOKEN_DOMAIN.as_bytes());
    input.extend_from_slice(canonical.as_bytes());
    RustCryptoProvider.hmac_sha256_verify(epoch_auth_key, &input, &candidate)
}

/// Pactium v1 Shamir GF(256) share with salted digest & RFC 6962 inclusion proof.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PactiumShamirShare {
    pub index: u8,
    pub threshold: u8,
    pub total_shares: u8,
    pub value_base64: String,
    pub salt_base64: String,
    pub commitment: String,
    pub inclusion_proof: PactiumInclusionProof,
}

/// Verifies a [`PactiumShamirShare`] commitment and RFC 6962 inclusion proof
/// against `commitment_root`.
pub fn verify_pactium_shamir_share(
    share: &PactiumShamirShare,
    commitment_root: &str,
) -> Result<(), Error> {
    if share.index == 0 {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    let salt = decode_base64(&share.salt_base64)?;
    if salt.len() != 32 {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    let val = decode_base64(&share.value_base64)?;
    if val.is_empty() {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    let expected = protocol_hash(
        "mpc.shamir.share",
        &serde_json::json!({
            "index": share.index,
            "saltBase64": share.salt_base64,
            "threshold": share.threshold,
            "totalShares": share.total_shares,
            "valueBase64": share.value_base64,
        }),
    )?;
    if expected != share.commitment {
        return Err(validation(ErrorCode::DigestMismatch));
    }
    let leaf = serde_json::json!({
        "commitment": share.commitment,
        "index": share.index,
    });
    verify_rfc6962_inclusion_proof(
        &share.inclusion_proof,
        Some(usize::from(share.total_shares)),
        Some(commitment_root),
        Some(&leaf),
    )
}

/// Verifies the salted secret commitment `"mpc.shamir.secret"` for a
/// reconstructed secret.
pub fn verify_pactium_secret_commitment(
    secret: &[u8],
    secret_salt_base64: &str,
    expected_secret_commitment: &str,
) -> Result<(), Error> {
    let actual = protocol_hash(
        "mpc.shamir.secret",
        &serde_json::json!({
            "secretBase64": encode_standard_base64(secret),
            "secretSaltBase64": secret_salt_base64,
        }),
    )?;
    if actual != expected_secret_commitment {
        return Err(validation(ErrorCode::DigestMismatch));
    }
    Ok(())
}

// ============================================================================
// 7. Pactium BlindCommit Hash-DAG & SnapshotProof Verifiers
// ============================================================================

/// Pactium v1 `BlindCommit` (`hash-dag-and-blind-commit.json`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PactiumBlindCommit {
    pub protocol: String,
    pub kind: String,
    pub ledger_id: String,
    pub epoch: u64,
    pub seq: u64,
    pub parent_hashes: Vec<String>,
    pub payload_cid: String,
    pub payload_bytes: u64,
    pub state_root: String,
    pub created_at: String,
    pub commit_id: String,
    pub commit_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blind_token: Option<PactiumBlindWriteToken>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<Value>,
}

/// Computes canonical `commitHash` for a [`PactiumBlindCommit`].
pub fn compute_blind_commit_hash(commit: &PactiumBlindCommit) -> Result<String, Error> {
    protocol_hash(
        "blind.commit",
        &serde_json::json!({
            "createdAt": commit.created_at,
            "epoch": commit.epoch,
            "kind": commit.kind,
            "ledgerId": commit.ledger_id,
            "parentHashes": commit.parent_hashes,
            "payloadBytes": commit.payload_bytes,
            "payloadCid": commit.payload_cid,
            "protocol": commit.protocol,
            "seq": commit.seq,
            "stateRoot": commit.state_root,
        }),
    )
}

/// Computes canonical `commitId = "bc_" + commitHash.hex[0..32]`.
#[must_use]
pub fn compute_blind_commit_id(commit_hash: &str) -> String {
    let hex = commit_hash.strip_prefix("sha256:").unwrap_or(commit_hash);
    format!("bc_{}", &hex[..hex.len().min(32)])
}

/// Deterministic multi-branch Hash-DAG merge state root commitment.
pub fn compute_dag_merge_state_root(
    ledger_id: &str,
    epoch: u64,
    parent_hashes: &[String],
    merge_payload_cid: &str,
) -> Result<String, Error> {
    let mut sorted = parent_hashes.to_vec();
    sorted.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    protocol_hash(
        "dag.merge",
        &serde_json::json!({
            "epoch": epoch,
            "ledgerId": ledger_id,
            "mergePayloadCid": merge_payload_cid,
            "parentHashes": sorted,
        }),
    )
}

/// One finding produced by [`verify_pactium_dag_consistency`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PactiumDagFinding {
    pub code: &'static str,
    pub commit_hash: String,
}

/// Verifies a set of [`PactiumBlindCommit`]s for causal parent linkage,
/// canonical `commitHash`/`commitId`, monotonic `epoch`/`seq`, and light-client
/// split-view / equivocation detection against `trusted_head_hashes`.
pub fn verify_pactium_dag_consistency(
    commits: &[PactiumBlindCommit],
    trusted_head_hashes: &[String],
) -> Result<Vec<String>, Vec<PactiumDagFinding>> {
    let mut findings = Vec::new();
    let mut by_hash: BTreeMap<String, &PactiumBlindCommit> = BTreeMap::new();
    let mut children_of: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for commit in commits {
        let sorted_unique = commit.parent_hashes.windows(2).all(|w| w[0] < w[1])
            && commit
                .parent_hashes
                .iter()
                .all(|h| parse_sha256_prefixed(h).is_ok());
        if !sorted_unique {
            findings.push(PactiumDagFinding {
                code: "dag_unsorted_or_duplicate_parents",
                commit_hash: commit.commit_hash.clone(),
            });
        }
        match compute_blind_commit_hash(commit) {
            Ok(expected)
                if expected == commit.commit_hash
                    && compute_blind_commit_id(&expected) == commit.commit_id => {}
            _ => {
                findings.push(PactiumDagFinding {
                    code: "dag_commit_hash_mismatch",
                    commit_hash: commit.commit_hash.clone(),
                });
            }
        }
        by_hash.entry(commit.commit_hash.clone()).or_insert(commit);
        children_of.entry(commit.commit_hash.clone()).or_default();
    }

    for commit in by_hash.values() {
        if commit.parent_hashes.is_empty() {
            if commit.seq != 0 || commit.epoch != 0 {
                findings.push(PactiumDagFinding {
                    code: "dag_missing_parent",
                    commit_hash: commit.commit_hash.clone(),
                });
            }
        } else {
            let mut max_epoch = 0_u64;
            let mut max_seq: Option<u64> = None;
            for p_hash in &commit.parent_hashes {
                let Some(parent) = by_hash.get(p_hash) else {
                    findings.push(PactiumDagFinding {
                        code: "dag_missing_parent",
                        commit_hash: commit.commit_hash.clone(),
                    });
                    continue;
                };
                if let Some(kids) = children_of.get_mut(p_hash) {
                    kids.push(commit.commit_hash.clone());
                }
                max_epoch = max_epoch.max(parent.epoch);
                max_seq = Some(max_seq.map_or(parent.seq, |cur| cur.max(parent.seq)));
            }
            if commit.epoch < max_epoch {
                findings.push(PactiumDagFinding {
                    code: "dag_epoch_regression",
                    commit_hash: commit.commit_hash.clone(),
                });
            }
            if let Some(ms) = max_seq
                && commit.seq <= ms
            {
                findings.push(PactiumDagFinding {
                    code: "dag_seq_regression",
                    commit_hash: commit.commit_hash.clone(),
                });
            }
        }
    }

    let mut heads: Vec<String> = children_of
        .iter()
        .filter(|(_, kids)| kids.is_empty())
        .map(|(h, _)| h.clone())
        .collect();
    heads.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));

    if !trusted_head_hashes.is_empty() {
        let mut reachable = BTreeSet::new();
        let mut stack = heads.clone();
        while let Some(cur) = stack.pop() {
            if !reachable.insert(cur.clone()) {
                continue;
            }
            if let Some(node) = by_hash.get(&cur) {
                for p in &node.parent_hashes {
                    if by_hash.contains_key(p) && !reachable.contains(p) {
                        stack.push(p.clone());
                    }
                }
            }
        }
        for trusted in trusted_head_hashes {
            if !by_hash.contains_key(trusted) {
                findings.push(PactiumDagFinding {
                    code: "dag_split_view_detected",
                    commit_hash: trusted.clone(),
                });
            } else if !reachable.contains(trusted) {
                findings.push(PactiumDagFinding {
                    code: "dag_missing_trusted_ancestor",
                    commit_hash: trusted.clone(),
                });
            }
        }
    }

    if findings.is_empty() {
        Ok(heads)
    } else {
        Err(findings)
    }
}

/// Delta descriptor inside a Pactium v1 `SnapshotProof` (`snapshot-proof.json`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PactiumSnapshotDelta {
    pub commit_hash: String,
    pub payload_cid: String,
    pub seq: u64,
    pub epoch: u64,
}

/// Computes `deltaMerkleRoot` for `deltas` per `pactium.v1` RFC 6962 rules.
pub fn compute_pactium_delta_merkle_root(deltas: &[PactiumSnapshotDelta]) -> Result<String, Error> {
    let mut leaves = Vec::with_capacity(deltas.len());
    for d in deltas {
        leaves.push(rfc6962_leaf_hash_value(&serde_json::json!({
            "commitHash": d.commit_hash,
            "epoch": d.epoch,
            "payloadCid": d.payload_cid,
            "seq": d.seq,
        }))?);
    }
    compute_rfc6962_merkle_root(&leaves)
}

/// Verifies a full Pactium v1 `SnapshotProof` JSON document (`snapshot-proof.json`):
/// checks `transitionHash`, `prevStateRoot`, `deltaMerkleRoot`, RFC 6962
/// `ledgerConsistencyProof`, `deltaInclusionProofs`, and ML-DSA-87 quorum signatures.
pub fn verify_pactium_snapshot_proof(
    proof_json: &Value,
    expected_prev_state_root: Option<&str>,
    deltas: Option<&[PactiumSnapshotDelta]>,
    trusted_signers: &[PactiumTrustedSigner],
    quorum_mode: &PactiumQuorumMode,
) -> Result<(), Error> {
    let obj = proof_json
        .as_object()
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    if obj.get("protocol").and_then(Value::as_str) != Some(PACTIUM_PROTOCOL)
        || obj.get("kind").and_then(Value::as_str) != Some("pactium.snapshot-proof")
    {
        return Err(validation(ErrorCode::UnknownProfile));
    }

    let cp_val = obj
        .get("checkpoint")
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    let cp = cp_val
        .as_object()
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;

    let prev_root = cp
        .get("prevStateRoot")
        .and_then(Value::as_str)
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    let delta_root = cp
        .get("deltaMerkleRoot")
        .and_then(Value::as_str)
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    let next_root = cp
        .get("nextStateRoot")
        .and_then(Value::as_str)
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    let snapshot_cid = cp
        .get("snapshotCid")
        .and_then(Value::as_str)
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    let claimed_transition = cp
        .get("transitionHash")
        .and_then(Value::as_str)
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    let delta_count =
        cp.get("deltaCount")
            .and_then(Value::as_u64)
            .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))? as usize;

    parse_sha256_prefixed(prev_root)?;
    parse_sha256_prefixed(delta_root)?;
    parse_sha256_prefixed(next_root)?;
    parse_cid_sha256(snapshot_cid)?;

    if let Some(expected_prev) = expected_prev_state_root
        && prev_root != expected_prev
    {
        return Err(validation(ErrorCode::StateRollback));
    }

    // Read ledger heads first so we can verify signed ledger-head anchoring
    // whenever the checkpoint carries the 4 Pactium ledger-head fields (R2B-P0-03).
    let prev_head = obj
        .get("prevLedgerHead")
        .and_then(Value::as_object)
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    let next_head = obj
        .get("nextLedgerHead")
        .and_then(Value::as_object)
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    let prev_size = prev_head
        .get("size")
        .and_then(Value::as_u64)
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))? as usize;
    let prev_head_root = prev_head
        .get("rootHash")
        .and_then(Value::as_str)
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    let next_size = next_head
        .get("size")
        .and_then(Value::as_u64)
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))? as usize;
    let next_head_root = next_head
        .get("rootHash")
        .and_then(Value::as_str)
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;

    let mut transition_map = Map::new();
    transition_map.insert(
        "deltaCount".to_owned(),
        cp.get("deltaCount").cloned().unwrap_or(Value::Null),
    );
    transition_map.insert(
        "deltaMerkleRoot".to_owned(),
        Value::String(delta_root.to_owned()),
    );
    transition_map.insert(
        "epoch".to_owned(),
        cp.get("epoch").cloned().unwrap_or(Value::Null),
    );
    transition_map.insert(
        "fromSeq".to_owned(),
        cp.get("fromSeq").cloned().unwrap_or(Value::Null),
    );
    transition_map.insert(
        "ledgerId".to_owned(),
        cp.get("ledgerId").cloned().unwrap_or(Value::Null),
    );
    transition_map.insert(
        "nextStateRoot".to_owned(),
        Value::String(next_root.to_owned()),
    );
    transition_map.insert(
        "parentHeadHashes".to_owned(),
        cp.get("parentHeadHashes").cloned().unwrap_or(Value::Null),
    );
    transition_map.insert(
        "prevStateRoot".to_owned(),
        Value::String(prev_root.to_owned()),
    );
    transition_map.insert(
        "snapshotBytes".to_owned(),
        cp.get("snapshotBytes").cloned().unwrap_or(Value::Null),
    );
    transition_map.insert(
        "snapshotCid".to_owned(),
        Value::String(snapshot_cid.to_owned()),
    );
    transition_map.insert(
        "toSeq".to_owned(),
        cp.get("toSeq").cloned().unwrap_or(Value::Null),
    );

    let has_any_ledger_anchor = cp.contains_key("prevLedgerSize")
        || cp.contains_key("prevLedgerRootHash")
        || cp.contains_key("nextLedgerSize")
        || cp.contains_key("nextLedgerRootHash");
    if has_any_ledger_anchor {
        let cp_prev_size =
            cp.get("prevLedgerSize")
                .and_then(Value::as_u64)
                .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))? as usize;
        let cp_prev_root = cp
            .get("prevLedgerRootHash")
            .and_then(Value::as_str)
            .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
        let cp_next_size =
            cp.get("nextLedgerSize")
                .and_then(Value::as_u64)
                .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))? as usize;
        let cp_next_root = cp
            .get("nextLedgerRootHash")
            .and_then(Value::as_str)
            .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
        if cp_prev_size != prev_size
            || cp_prev_root != prev_head_root
            || cp_next_size != next_size
            || cp_next_root != next_head_root
        {
            return Err(validation(ErrorCode::DigestMismatch));
        }
        transition_map.insert(
            "prevLedgerSize".to_owned(),
            Value::Number((cp_prev_size as u64).into()),
        );
        transition_map.insert(
            "prevLedgerRootHash".to_owned(),
            Value::String(cp_prev_root.to_owned()),
        );
        transition_map.insert(
            "nextLedgerSize".to_owned(),
            Value::Number((cp_next_size as u64).into()),
        );
        transition_map.insert(
            "nextLedgerRootHash".to_owned(),
            Value::String(cp_next_root.to_owned()),
        );
    }

    let recomputed_transition =
        protocol_hash("snapshot.transition", &Value::Object(transition_map))?;
    if recomputed_transition != claimed_transition {
        return Err(validation(ErrorCode::DigestMismatch));
    }

    if let Some(d_list) = deltas {
        if d_list.len() != delta_count {
            return Err(validation(ErrorCode::DigestMismatch));
        }
        let recomputed_delta_root = compute_pactium_delta_merkle_root(d_list)?;
        if recomputed_delta_root != delta_root {
            return Err(validation(ErrorCode::DigestMismatch));
        }
    }

    // Verify RFC 6962 ledger consistency proof
    let consistency: PactiumConsistencyProof = serde_json::from_value(
        obj.get("ledgerConsistencyProof")
            .cloned()
            .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?,
    )
    .map_err(|_| validation(ErrorCode::InvalidRepresentation))?;
    verify_rfc6962_consistency_proof(
        &consistency,
        Some((prev_size, prev_head_root)),
        Some((next_size, next_head_root)),
    )?;

    // Verify delta inclusion proofs
    let inc_proofs: Vec<PactiumInclusionProof> = serde_json::from_value(
        obj.get("deltaInclusionProofs")
            .cloned()
            .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?,
    )
    .map_err(|_| validation(ErrorCode::InvalidRepresentation))?;
    if delta_count > 0 && inc_proofs.is_empty() {
        return Err(validation(ErrorCode::DigestMismatch));
    }
    for inc in &inc_proofs {
        verify_rfc6962_inclusion_proof(inc, Some(delta_count), Some(delta_root), None)?;
    }

    // Verify ML-DSA-87 quorum signatures on checkpoint
    let created_at = cp.get("createdAt").and_then(Value::as_str);
    verify_pactium_flat_envelope(
        cp_val,
        ENVELOPE_DOMAIN_SNAPSHOT,
        trusted_signers,
        quorum_mode,
        created_at,
    )?;

    Ok(())
}

// ============================================================================
// 8. Stateful Binary Hash-DAG & Binary Merkle Helpers (for Cordinary Blind Rooms)
// ============================================================================

/// Reason a binary Hash-DAG node was rejected as a split-view or equivocation fork.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForkReason {
    /// Two different `event_hash` values claimed the same `(epoch, sequence)`.
    ConflictingSequence,
    /// Two different `state_root` values claimed the same causal parent set and payload.
    ConflictingStateRoot,
    /// An already accepted `event_hash` was re-presented with different content.
    ConflictingEventBody,
}

/// Outcome of verifying one Hash-DAG node in [`HashDagVerifier`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DagVerdict {
    Accepted,
    AlreadyAccepted,
    MissingParents(Vec<[u8; 32]>),
    EquivocationFork {
        existing: [u8; 32],
        conflicting: [u8; 32],
        reason: ForkReason,
    },
    InvalidCommitment,
}

/// One node in a binary blind-commitment Hash-DAG.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DagNode {
    pub event_hash: [u8; 32],
    pub epoch: u64,
    pub sequence: u64,
    pub parent_hashes: Vec<[u8; 32]>,
    pub payload_cid: [u8; 32],
    pub state_root: [u8; 32],
}

/// Computes the deterministic binary event hash commitment for a [`DagNode`].
#[must_use]
pub fn compute_dag_event_hash(
    epoch: u64,
    sequence: u64,
    parent_hashes: &[[u8; 32]],
    payload_cid: &[u8; 32],
) -> [u8; 32] {
    let mut sorted_parents = parent_hashes.to_vec();
    sorted_parents.sort_unstable();
    let mut input =
        Vec::with_capacity(D_DAG_EVENT_HASH.len() + 8 + 8 + 4 + sorted_parents.len() * 32 + 32);
    input.extend_from_slice(D_DAG_EVENT_HASH);
    input.extend_from_slice(&epoch.to_be_bytes());
    input.extend_from_slice(&sequence.to_be_bytes());
    input.extend_from_slice(&(sorted_parents.len() as u32).to_be_bytes());
    for parent in &sorted_parents {
        input.extend_from_slice(parent);
    }
    input.extend_from_slice(payload_cid);
    RustCryptoProvider.sha256(&input)
}

/// Stateful light-client Hash-DAG parent-linkage and equivocation/fork detector.
#[derive(Clone, Debug, Default)]
pub struct HashDagVerifier {
    nodes: BTreeMap<[u8; 32], DagNode>,
    heads: BTreeSet<[u8; 32]>,
    compacted_anchors: BTreeSet<[u8; 32]>,
    seq_index: BTreeMap<(u64, u64), [u8; 32]>,
    causal_state_index: BTreeMap<CausalStateKey, [u8; 32]>,
    latest_state_root: [u8; 32],
}

impl HashDagVerifier {
    #[must_use]
    pub fn new(initial_state_root: [u8; 32]) -> Self {
        Self {
            nodes: BTreeMap::new(),
            heads: BTreeSet::new(),
            compacted_anchors: BTreeSet::new(),
            seq_index: BTreeMap::new(),
            causal_state_index: BTreeMap::new(),
            latest_state_root: initial_state_root,
        }
    }

    pub fn anchor_checkpoint(
        &mut self,
        checkpoint_hash: [u8; 32],
        state_root: [u8; 32],
        epoch: u64,
        sequence: u64,
    ) {
        self.anchor_checkpoint_with_anchors(checkpoint_hash, state_root, epoch, sequence, &[]);
    }

    /// Installs a verified snapshot checkpoint while retaining both previously
    /// observed ancestor hashes and explicit `compacted_anchors` (pruned parent
    /// hashes covered by the snapshot) so concurrent uncompacted events whose
    /// parent was compacted never fail with `MissingParents` (`R2B-P0-04`).
    pub fn anchor_checkpoint_with_anchors(
        &mut self,
        checkpoint_hash: [u8; 32],
        state_root: [u8; 32],
        epoch: u64,
        sequence: u64,
        extra_anchors: &[[u8; 32]],
    ) {
        for existing_hash in self.nodes.keys() {
            self.compacted_anchors.insert(*existing_hash);
        }
        for anchor_hash in extra_anchors {
            self.compacted_anchors.insert(*anchor_hash);
        }
        self.compacted_anchors.insert(checkpoint_hash);
        let anchor = DagNode {
            event_hash: checkpoint_hash,
            epoch,
            sequence,
            parent_hashes: Vec::new(),
            payload_cid: checkpoint_hash,
            state_root,
        };
        self.nodes.clear();
        self.seq_index.clear();
        self.causal_state_index.clear();
        self.nodes.insert(checkpoint_hash, anchor);
        self.heads.clear();
        self.heads.insert(checkpoint_hash);
        self.seq_index.insert((epoch, sequence), checkpoint_hash);
        self.latest_state_root = state_root;
    }

    /// Registers authenticated compacted parent boundary hashes so concurrent
    /// uncompacted events referencing those pruned ancestors verify cleanly.
    pub fn add_compacted_anchors(&mut self, anchors: &[[u8; 32]]) {
        for h in anchors {
            self.compacted_anchors.insert(*h);
        }
    }

    #[must_use]
    pub fn compacted_anchors(&self) -> Vec<[u8; 32]> {
        self.compacted_anchors.iter().copied().collect()
    }

    /// Returns sorted DAG event hashes whose `payload_cid` is contained in
    /// `payload_cids` so snapshot compaction can bind pruned causal parents to
    /// the signed snapshot envelope (`R4-P0-03`).
    #[must_use]
    pub fn event_hashes_for_payload_cids(&self, payload_cids: &[[u8; 32]]) -> Vec<[u8; 32]> {
        if payload_cids.is_empty() {
            return Vec::new();
        }
        let cid_set: BTreeSet<[u8; 32]> = payload_cids.iter().copied().collect();
        let mut hashes: BTreeSet<[u8; 32]> = BTreeSet::new();
        for (event_hash, node) in &self.nodes {
            if cid_set.contains(&node.payload_cid) {
                hashes.insert(*event_hash);
            }
        }
        hashes.into_iter().collect()
    }

    pub fn admit(&mut self, node: DagNode, enforce_event_hash: bool) -> DagVerdict {
        if enforce_event_hash {
            let expected = compute_dag_event_hash(
                node.epoch,
                node.sequence,
                &node.parent_hashes,
                &node.payload_cid,
            );
            if expected != node.event_hash {
                return DagVerdict::InvalidCommitment;
            }
        }

        if let Some(existing) = self.nodes.get(&node.event_hash) {
            return if existing == &node {
                DagVerdict::AlreadyAccepted
            } else {
                DagVerdict::EquivocationFork {
                    existing: existing.event_hash,
                    conflicting: node.event_hash,
                    reason: ForkReason::ConflictingEventBody,
                }
            };
        }

        if let Some(&existing_hash) = self.seq_index.get(&(node.epoch, node.sequence))
            && existing_hash != node.event_hash
        {
            return DagVerdict::EquivocationFork {
                existing: existing_hash,
                conflicting: node.event_hash,
                reason: ForkReason::ConflictingSequence,
            };
        }

        if !self.nodes.is_empty() && node.parent_hashes.is_empty() {
            return DagVerdict::InvalidCommitment;
        }
        let mut missing = Vec::new();
        for parent in &node.parent_hashes {
            if !self.nodes.contains_key(parent) && !self.compacted_anchors.contains(parent) {
                missing.push(*parent);
            }
        }
        if !missing.is_empty() {
            return DagVerdict::MissingParents(missing);
        }

        let mut sorted_parents = node.parent_hashes.clone();
        sorted_parents.sort_unstable();
        let causal_key = (node.epoch, sorted_parents, node.payload_cid);
        if let Some(&existing_root) = self.causal_state_index.get(&causal_key)
            && existing_root != node.state_root
        {
            return DagVerdict::EquivocationFork {
                existing: existing_root,
                conflicting: node.state_root,
                reason: ForkReason::ConflictingStateRoot,
            };
        }

        for parent in &node.parent_hashes {
            self.heads.remove(parent);
        }
        self.heads.insert(node.event_hash);
        self.seq_index
            .insert((node.epoch, node.sequence), node.event_hash);
        self.causal_state_index.insert(causal_key, node.state_root);
        self.latest_state_root = node.state_root;
        self.nodes.insert(node.event_hash, node);
        DagVerdict::Accepted
    }

    #[must_use]
    pub fn heads(&self) -> Vec<[u8; 32]> {
        self.heads.iter().copied().collect()
    }

    #[must_use]
    pub const fn latest_state_root(&self) -> [u8; 32] {
        self.latest_state_root
    }

    #[must_use]
    pub fn contains(&self, event_hash: &[u8; 32]) -> bool {
        self.nodes.contains_key(event_hash)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

/// One step in a binary Merkle inclusion proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MerkleProofStep {
    pub sibling: [u8; 32],
    pub is_left: bool,
}

/// Binary Merkle inclusion proof against a domain-separated SHA-256 tree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerkleInclusionProof {
    pub leaf: [u8; 32],
    pub steps: Vec<MerkleProofStep>,
    pub expected_root: [u8; 32],
}

/// Computes the domain-separated binary Merkle root of 32-byte `leaves`.
#[must_use]
pub fn compute_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return RustCryptoProvider.sha256(b"");
    }
    let hashed: Vec<[u8; 32]> = leaves.iter().map(merkle_leaf_hash).collect();
    compute_rfc6962_bytes_root(&hashed)
}

fn compute_rfc6962_bytes_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.len() == 1 {
        return leaves[0];
    }
    let k = largest_power_of_two_less_than(leaves.len());
    let left = compute_rfc6962_bytes_root(&leaves[..k]);
    let right = compute_rfc6962_bytes_root(&leaves[k..]);
    merkle_node_hash(&left, &right)
}

/// Builds a binary RFC 6962 [`MerkleInclusionProof`] for `leaves[leaf_index]`.
pub fn build_merkle_proof(
    leaves: &[[u8; 32]],
    leaf_index: usize,
) -> Result<MerkleInclusionProof, Error> {
    if leaves.is_empty() || leaf_index >= leaves.len() {
        return Err(validation(ErrorCode::BoundExceeded));
    }
    let hashed: Vec<[u8; 32]> = leaves.iter().map(merkle_leaf_hash).collect();
    let expected_root = compute_rfc6962_bytes_root(&hashed);
    let mut steps = Vec::new();
    build_rfc6962_steps(&hashed, leaf_index, &mut steps);
    Ok(MerkleInclusionProof {
        leaf: leaves[leaf_index],
        steps,
        expected_root,
    })
}

fn build_rfc6962_steps(leaves: &[[u8; 32]], index: usize, out: &mut Vec<MerkleProofStep>) {
    if leaves.len() <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(leaves.len());
    if index < k {
        build_rfc6962_steps(&leaves[..k], index, out);
        out.push(MerkleProofStep {
            sibling: compute_rfc6962_bytes_root(&leaves[k..]),
            is_left: false,
        });
    } else {
        build_rfc6962_steps(&leaves[k..], index - k, out);
        out.push(MerkleProofStep {
            sibling: compute_rfc6962_bytes_root(&leaves[..k]),
            is_left: true,
        });
    }
}

/// Verifies a binary [`MerkleInclusionProof`].
pub fn verify_merkle_inclusion(proof: &MerkleInclusionProof) -> Result<(), Error> {
    let mut current = merkle_leaf_hash(&proof.leaf);
    for step in &proof.steps {
        current = if step.is_left {
            merkle_node_hash(&step.sibling, &current)
        } else {
            merkle_node_hash(&current, &step.sibling)
        };
    }
    if current != proof.expected_root {
        return Err(validation(ErrorCode::DigestMismatch));
    }
    Ok(())
}

/// Snapshot compaction consistency commitment for binary blind rooms:
/// `(prevStateRoot, deltaMerkleRoot, nextStateRoot)` bound to `snapshot_cid`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotConsistencyProof {
    pub prev_state_root: [u8; 32],
    pub delta_merkle_root: [u8; 32],
    pub next_state_root: [u8; 32],
    pub snapshot_cid: [u8; 32],
    pub delta_cids: Vec<[u8; 32]>,
    pub envelope: Option<SignedEnvelope>,
}

/// Deterministically derives `nextStateRoot` from
/// `(prevStateRoot, deltaMerkleRoot, snapshotCid)`.
#[must_use]
pub fn compute_next_state_root(
    prev_state_root: &[u8; 32],
    delta_merkle_root: &[u8; 32],
    snapshot_cid: &[u8; 32],
) -> [u8; 32] {
    let mut input = Vec::with_capacity(D_SNAPSHOT_NEXT_STATE.len() + 96);
    input.extend_from_slice(D_SNAPSHOT_NEXT_STATE);
    input.extend_from_slice(prev_state_root);
    input.extend_from_slice(delta_merkle_root);
    input.extend_from_slice(snapshot_cid);
    RustCryptoProvider.sha256(&input)
}

/// Lightweight signed snapshot transition header retained across blob GCs so
/// offline devices behind by `>= 2` snapshot compactions can verify the
/// continuous transition chain `R_0 -> R_1 -> ... -> R_k` before applying `R_k`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotTransitionHeader {
    pub epoch: u64,
    #[serde(deserialize_with = "deserialize_bytes32_or_hex")]
    pub prev_state_root: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes32_or_hex")]
    pub delta_merkle_root: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes32_or_hex")]
    pub next_state_root: [u8; 32],
    #[serde(deserialize_with = "deserialize_bytes32_or_hex")]
    pub snapshot_cid: [u8; 32],
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delta_cids: Vec<[u8; 32]>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_vec_bytes32_or_hex"
    )]
    pub compacted_parent_hashes: Vec<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<SignedEnvelope>,
}

fn deserialize_vec_bytes32_or_hex<'de, D>(deserializer: D) -> Result<Vec<[u8; 32]>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let items: Vec<Value> = Vec::deserialize(deserializer)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let arr = match item {
            Value::String(s) => decode_hex_32(s.strip_prefix("sha256:").unwrap_or(&s))
                .map_err(|_| serde::de::Error::custom("invalid 32-byte hex digest"))?,
            Value::Array(bytes) if bytes.len() == 32 => {
                let mut arr = [0_u8; 32];
                for (idx, b) in bytes.iter().enumerate() {
                    arr[idx] = b
                        .as_u64()
                        .and_then(|n| u8::try_from(n).ok())
                        .ok_or_else(|| serde::de::Error::custom("expected byte 0..=255"))?;
                }
                arr
            }
            _ => {
                return Err(serde::de::Error::custom(
                    "expected 32-byte array or 64-char hex string",
                ));
            }
        };
        out.push(arr);
    }
    Ok(out)
}

/// Outcome of verifying a snapshot or snapshot header chain against local state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SnapshotApplyStatus {
    /// Snapshot transitions cleanly from local state (directly or via `steps_verified` chain links).
    Advance { steps_verified: usize },
    /// Snapshot `next_state_root` already matches local state root (idempotent replay).
    AlreadyApplied,
}

fn deserialize_bytes32_or_hex<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = Value::deserialize(deserializer)?;
    match val {
        Value::String(s) => decode_hex_32(s.strip_prefix("sha256:").unwrap_or(&s))
            .map_err(|_| serde::de::Error::custom("invalid 32-byte hex digest")),
        Value::Array(items) => {
            if items.len() != 32 {
                return Err(serde::de::Error::custom("expected 32 bytes"));
            }
            let mut out = [0_u8; 32];
            for (idx, item) in items.iter().enumerate() {
                let b = item
                    .as_u64()
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or_else(|| serde::de::Error::custom("expected byte 0..=255"))?;
                out[idx] = b;
            }
            Ok(out)
        }
        _ => Err(serde::de::Error::custom(
            "expected 32-byte array or 64-char hex string",
        )),
    }
}

struct SnapshotBinding<'a> {
    epoch: Option<u64>,
    prev_state_root: &'a [u8; 32],
    delta_merkle_root: &'a [u8; 32],
    next_state_root: &'a [u8; 32],
    snapshot_cid: &'a [u8; 32],
}

fn verify_snapshot_envelope_binding(
    envelope: &SignedEnvelope,
    binding: SnapshotBinding<'_>,
    resolver: &KeyResolver<'_>,
    min_signers: usize,
) -> Result<(), Error> {
    if envelope.domain != ENVELOPE_DOMAIN_SNAPSHOT
        && envelope.domain != ENVELOPE_DOMAIN_SNAPSHOT_LEGACY
    {
        return Err(validation(ErrorCode::UnknownProfile));
    }
    verify_signed_envelope(envelope, resolver, min_signers)?;
    let prev_hex = encode_hex(binding.prev_state_root);
    let delta_hex = encode_hex(binding.delta_merkle_root);
    let next_hex = encode_hex(binding.next_state_root);
    let cid_hex = encode_hex(binding.snapshot_cid);
    let core_obj = envelope
        .core
        .as_object()
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    if let Some(epoch) = binding.epoch
        && core_obj.get("epoch").and_then(Value::as_u64) != Some(epoch)
    {
        return Err(validation(ErrorCode::ContentIdentityMismatch));
    }
    let matches = core_obj.get("prevStateRoot").and_then(Value::as_str) == Some(prev_hex.as_str())
        && core_obj.get("deltaMerkleRoot").and_then(Value::as_str) == Some(delta_hex.as_str())
        && core_obj.get("nextStateRoot").and_then(Value::as_str) == Some(next_hex.as_str())
        && core_obj.get("snapshotCid").and_then(Value::as_str) == Some(cid_hex.as_str());
    if !matches {
        return Err(validation(ErrorCode::ContentIdentityMismatch));
    }
    Ok(())
}

/// Authoritative per-epoch quorum verification policy for snapshots and
/// historical [`SnapshotTransitionHeader`]s across epoch rotations (`R4-P0-03`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotEpochPolicy {
    pub eligible_signers: BTreeMap<String, Vec<u8>>,
    pub min_signers: usize,
}

impl SnapshotEpochPolicy {
    /// Creates an authoritative epoch policy. `min_signers` is clamped to at
    /// least `1` so snapshot verification can never degrade to unsigned acceptance.
    #[must_use]
    pub fn new(eligible_signers: BTreeMap<String, Vec<u8>>, min_signers: usize) -> Self {
        Self {
            eligible_signers,
            min_signers: min_signers.max(1),
        }
    }

    fn validate(&self) -> Result<(), Error> {
        if self.eligible_signers.is_empty() || self.min_signers == 0 {
            return Err(Error::terminal(
                ErrorCode::AuthorizationFailed,
                Stage::Validation,
            ));
        }
        Ok(())
    }

    fn resolve(&self, key_id: &str) -> Option<Vec<u8>> {
        self.eligible_signers.get(key_id).cloned()
    }
}

fn verify_snapshot_proof_integrity(
    proof: &SnapshotConsistencyProof,
    expected_epoch: Option<u64>,
    key_resolver: Option<&KeyResolver<'_>>,
    min_signers: usize,
) -> Result<(), Error> {
    let computed_delta_root = compute_merkle_root(&proof.delta_cids);
    if computed_delta_root != proof.delta_merkle_root {
        return Err(validation(ErrorCode::DigestMismatch));
    }
    let computed_next_root = compute_next_state_root(
        &proof.prev_state_root,
        &proof.delta_merkle_root,
        &proof.snapshot_cid,
    );
    if computed_next_root != proof.next_state_root {
        return Err(validation(ErrorCode::DigestMismatch));
    }
    if let Some(resolver) = key_resolver {
        let Some(envelope) = &proof.envelope else {
            return Err(Error::terminal(
                ErrorCode::AuthorizationFailed,
                Stage::Validation,
            ));
        };
        verify_snapshot_envelope_binding(
            envelope,
            SnapshotBinding {
                epoch: expected_epoch,
                prev_state_root: &proof.prev_state_root,
                delta_merkle_root: &proof.delta_merkle_root,
                next_state_root: &proof.next_state_root,
                snapshot_cid: &proof.snapshot_cid,
            },
            resolver,
            min_signers.max(1),
        )?;
    } else if min_signers > 0 {
        return Err(Error::terminal(
            ErrorCode::AuthorizationFailed,
            Stage::Validation,
        ));
    }
    Ok(())
}

/// Parses a `pactium_proof_json` payload into its [`SnapshotConsistencyProof`]
/// plus any optional `"headerChain"` of [`SnapshotTransitionHeader`]s attached
/// by the station for multi-compaction catch-up.
pub fn parse_snapshot_proof_with_chain(
    proof_json: &[u8],
) -> Result<(SnapshotConsistencyProof, Vec<SnapshotTransitionHeader>), Error> {
    let val: Value = serde_json::from_slice(proof_json)
        .map_err(|_| validation(ErrorCode::InvalidRepresentation))?;
    let proof: SnapshotConsistencyProof = serde_json::from_value(val.clone())
        .map_err(|_| validation(ErrorCode::InvalidRepresentation))?;
    let chain = match val.get("headerChain") {
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let hdr: SnapshotTransitionHeader = serde_json::from_value(item.clone())
                    .map_err(|_| validation(ErrorCode::InvalidRepresentation))?;
                out.push(hdr);
            }
            out
        }
        Some(Value::Null) | None => Vec::new(),
        Some(_) => return Err(validation(ErrorCode::InvalidRepresentation)),
    };
    Ok((proof, chain))
}

/// Parses optional `"compactedParentHashes"` (pruned causal boundary anchors
/// covered by a snapshot) embedded in a `pactium_proof_json` payload.
pub fn parse_snapshot_compacted_anchors(proof_json: &[u8]) -> Result<Vec<[u8; 32]>, Error> {
    let val: Value = serde_json::from_slice(proof_json)
        .map_err(|_| validation(ErrorCode::InvalidRepresentation))?;
    match val.get("compactedParentHashes") {
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::String(s) => {
                        let hex = s.strip_prefix("sha256:").unwrap_or(s);
                        out.push(decode_hex_32(hex)?);
                    }
                    Value::Array(bytes) if bytes.len() == 32 => {
                        let mut arr = [0_u8; 32];
                        for (idx, b) in bytes.iter().enumerate() {
                            arr[idx] = b
                                .as_u64()
                                .and_then(|n| u8::try_from(n).ok())
                                .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
                        }
                        out.push(arr);
                    }
                    _ => return Err(validation(ErrorCode::InvalidRepresentation)),
                }
            }
            Ok(out)
        }
        Some(Value::Null) | None => Ok(Vec::new()),
        Some(_) => Err(validation(ErrorCode::InvalidRepresentation)),
    }
}

fn collect_signed_anchors_from_envelope(
    envelope: Option<&SignedEnvelope>,
    out: &mut BTreeSet<[u8; 32]>,
    saw_commitment_field: &mut bool,
) -> Result<(), Error> {
    let Some(env) = envelope else {
        return Ok(());
    };
    let Some(core_obj) = env.core.as_object() else {
        return Ok(());
    };
    let Some(raw) = core_obj.get("compactedParentHashes") else {
        return Ok(());
    };
    *saw_commitment_field = true;
    let items = raw
        .as_array()
        .ok_or_else(|| validation(ErrorCode::InvalidRepresentation))?;
    for item in items {
        let hash = match item {
            Value::String(s) => decode_hex_32(s.strip_prefix("sha256:").unwrap_or(s))?,
            _ => return Err(validation(ErrorCode::InvalidRepresentation)),
        };
        if hash == [0_u8; 32] {
            return Err(validation(ErrorCode::InvalidRepresentation));
        }
        out.insert(hash);
    }
    Ok(())
}

/// Parses and validates `"compactedParentHashes"` against the signed snapshot
/// commitment(s) on `proof` and any `header_chain` entries (`R4-P0-03`).
///
/// Whenever `key_resolver` is `Some` or `min_signers > 0`, `min_signers` is
/// clamped to at least `1` (never defaulting to unsigned acceptance). Every
/// envelope contributing anchors (both `proof.envelope` and any header
/// envelope in `header_chain`) is cryptographically verified against
/// `(key_resolver, min_signers.max(1))`, and any non-empty
/// `compactedParentHashes` without a verified signed commitment fails closed.
pub fn verify_snapshot_compacted_anchors(
    proof_json: &[u8],
    proof: &SnapshotConsistencyProof,
    header_chain: &[SnapshotTransitionHeader],
    key_resolver: Option<&KeyResolver<'_>>,
    min_signers: usize,
) -> Result<Vec<[u8; 32]>, Error> {
    let anchors = parse_snapshot_compacted_anchors(proof_json)?;
    if anchors.contains(&[0_u8; 32]) {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    if key_resolver.is_none() && min_signers > 0 {
        return Err(Error::terminal(
            ErrorCode::AuthorizationFailed,
            Stage::Validation,
        ));
    }
    let effective_min_signers = min_signers.max(1);
    let mut signed_anchors = BTreeSet::new();
    let mut saw_commitment_field = false;
    if let Some(env) = proof.envelope.as_ref() {
        let mut proof_has_anchors = false;
        let mut proof_anchors = BTreeSet::new();
        collect_signed_anchors_from_envelope(
            Some(env),
            &mut proof_anchors,
            &mut proof_has_anchors,
        )?;
        if proof_has_anchors {
            let resolver = key_resolver.ok_or_else(|| {
                Error::terminal(ErrorCode::AuthorizationFailed, Stage::Validation)
            })?;
            verify_snapshot_envelope_binding(
                env,
                SnapshotBinding {
                    epoch: None,
                    prev_state_root: &proof.prev_state_root,
                    delta_merkle_root: &proof.delta_merkle_root,
                    next_state_root: &proof.next_state_root,
                    snapshot_cid: &proof.snapshot_cid,
                },
                resolver,
                effective_min_signers,
            )?;
            saw_commitment_field = true;
            signed_anchors.extend(proof_anchors);
        }
    }
    for header in header_chain {
        if let Some(env) = header.envelope.as_ref() {
            let mut hdr_has_anchors = false;
            let mut hdr_anchors = BTreeSet::new();
            collect_signed_anchors_from_envelope(
                Some(env),
                &mut hdr_anchors,
                &mut hdr_has_anchors,
            )?;
            if hdr_has_anchors {
                let resolver = key_resolver.ok_or_else(|| {
                    Error::terminal(ErrorCode::AuthorizationFailed, Stage::Validation)
                })?;
                verify_snapshot_envelope_binding(
                    env,
                    SnapshotBinding {
                        epoch: Some(header.epoch),
                        prev_state_root: &header.prev_state_root,
                        delta_merkle_root: &header.delta_merkle_root,
                        next_state_root: &header.next_state_root,
                        snapshot_cid: &header.snapshot_cid,
                    },
                    resolver,
                    effective_min_signers,
                )?;
                saw_commitment_field = true;
                signed_anchors.extend(hdr_anchors);
            }
        }
    }
    if anchors.is_empty() {
        return Ok(Vec::new());
    }
    if !saw_commitment_field {
        return Err(validation(ErrorCode::ContentIdentityMismatch));
    }
    for anchor in &anchors {
        if !signed_anchors.contains(anchor) {
            return Err(validation(ErrorCode::ContentIdentityMismatch));
        }
    }
    let dedup: BTreeSet<[u8; 32]> = anchors.into_iter().collect();
    Ok(dedup.into_iter().collect())
}

/// Parses and validates `"compactedParentHashes"` against signed snapshot
/// commitments using each snapshot/header's own authoritative epoch policy
/// (`R4-P0-03`). Fails closed if any contributing epoch lacks a valid policy
/// (`min_signers >= 1`, non-empty `eligible_signers`) or if any anchor lacks a
/// verified signed commitment.
pub fn verify_snapshot_compacted_anchors_with_epoch_policy(
    proof_json: &[u8],
    proof: &SnapshotConsistencyProof,
    header_chain: &[SnapshotTransitionHeader],
    target_epoch: u64,
    resolve_epoch_policy: &dyn Fn(u64) -> Option<SnapshotEpochPolicy>,
) -> Result<Vec<[u8; 32]>, Error> {
    let anchors = parse_snapshot_compacted_anchors(proof_json)?;
    if anchors.contains(&[0_u8; 32]) {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    let target_policy = resolve_epoch_policy(target_epoch)
        .ok_or_else(|| Error::terminal(ErrorCode::AuthorizationFailed, Stage::Validation))?;
    target_policy.validate()?;
    let mut signed_anchors = BTreeSet::new();
    let mut saw_commitment_field = false;
    if let Some(env) = proof.envelope.as_ref() {
        let mut proof_has_anchors = false;
        let mut proof_anchors = BTreeSet::new();
        collect_signed_anchors_from_envelope(
            Some(env),
            &mut proof_anchors,
            &mut proof_has_anchors,
        )?;
        if proof_has_anchors {
            let resolver = |key_id: &str| target_policy.resolve(key_id);
            verify_snapshot_envelope_binding(
                env,
                SnapshotBinding {
                    epoch: Some(target_epoch),
                    prev_state_root: &proof.prev_state_root,
                    delta_merkle_root: &proof.delta_merkle_root,
                    next_state_root: &proof.next_state_root,
                    snapshot_cid: &proof.snapshot_cid,
                },
                &resolver,
                target_policy.min_signers,
            )?;
            saw_commitment_field = true;
            signed_anchors.extend(proof_anchors);
        }
    }
    for header in header_chain {
        if let Some(env) = header.envelope.as_ref() {
            let mut hdr_has_anchors = false;
            let mut hdr_anchors = BTreeSet::new();
            collect_signed_anchors_from_envelope(
                Some(env),
                &mut hdr_anchors,
                &mut hdr_has_anchors,
            )?;
            if hdr_has_anchors {
                let hdr_policy = resolve_epoch_policy(header.epoch).ok_or_else(|| {
                    Error::terminal(ErrorCode::AuthorizationFailed, Stage::Validation)
                })?;
                hdr_policy.validate()?;
                let resolver = |key_id: &str| hdr_policy.resolve(key_id);
                verify_snapshot_envelope_binding(
                    env,
                    SnapshotBinding {
                        epoch: Some(header.epoch),
                        prev_state_root: &header.prev_state_root,
                        delta_merkle_root: &header.delta_merkle_root,
                        next_state_root: &header.next_state_root,
                        snapshot_cid: &header.snapshot_cid,
                    },
                    &resolver,
                    hdr_policy.min_signers,
                )?;
                saw_commitment_field = true;
                signed_anchors.extend(hdr_anchors);
            }
        }
    }
    if anchors.is_empty() {
        return Ok(Vec::new());
    }
    if !saw_commitment_field {
        return Err(validation(ErrorCode::ContentIdentityMismatch));
    }
    for anchor in &anchors {
        if !signed_anchors.contains(anchor) {
            return Err(validation(ErrorCode::ContentIdentityMismatch));
        }
    }
    let dedup: BTreeSet<[u8; 32]> = anchors.into_iter().collect();
    Ok(dedup.into_iter().collect())
}

/// Verifies a [`SnapshotConsistencyProof`] fail-closed before accepting a
/// compacted room snapshot or pruning intermediate deltas.
///
/// Idempotently accepts an already-applied snapshot where
/// `proof.next_state_root == *expected_prev_root` after verifying full proof
/// integrity and quorum signatures.
pub fn verify_snapshot_consistency(
    proof: &SnapshotConsistencyProof,
    expected_prev_root: &[u8; 32],
    key_resolver: Option<&KeyResolver<'_>>,
    min_signers: usize,
) -> Result<(), Error> {
    verify_snapshot_proof_integrity(proof, None, key_resolver, min_signers)?;
    if proof.prev_state_root == *expected_prev_root || proof.next_state_root == *expected_prev_root
    {
        return Ok(());
    }
    Err(validation(ErrorCode::StateRollback))
}

/// Verifies either a direct snapshot transition, an idempotent replay, or a
/// continuous signed [`SnapshotTransitionHeader`] chain (`R_0 -> R_1 -> ... -> R_k`)
/// linking `local_state_root` to `target_proof`.
pub fn verify_snapshot_header_chain(
    headers: &[SnapshotTransitionHeader],
    target_proof: &SnapshotConsistencyProof,
    local_state_root: &[u8; 32],
    key_resolver: Option<&KeyResolver<'_>>,
    min_signers: usize,
) -> Result<SnapshotApplyStatus, Error> {
    verify_snapshot_proof_integrity(target_proof, None, key_resolver, min_signers)?;

    if target_proof.next_state_root == *local_state_root {
        return Ok(SnapshotApplyStatus::AlreadyApplied);
    }
    if target_proof.prev_state_root == *local_state_root {
        return Ok(SnapshotApplyStatus::Advance { steps_verified: 1 });
    }
    if headers.is_empty() {
        return Err(validation(ErrorCode::StateRollback));
    }

    // Locate where `local_state_root` enters the header chain.
    let start_idx = if let Some(idx) = headers
        .iter()
        .position(|h| h.prev_state_root == *local_state_root)
    {
        idx
    } else if let Some(idx) = headers
        .iter()
        .position(|h| h.next_state_root == *local_state_root)
    {
        idx + 1
    } else {
        return Err(validation(ErrorCode::StateRollback));
    };

    let mut cursor = *local_state_root;
    let mut steps = 0_usize;
    for header in &headers[start_idx..] {
        if header.prev_state_root != cursor {
            return Err(validation(ErrorCode::StateRollback));
        }
        if !header.delta_cids.is_empty()
            && compute_merkle_root(&header.delta_cids) != header.delta_merkle_root
        {
            return Err(validation(ErrorCode::DigestMismatch));
        }
        let expected_next = compute_next_state_root(
            &header.prev_state_root,
            &header.delta_merkle_root,
            &header.snapshot_cid,
        );
        if expected_next != header.next_state_root {
            return Err(validation(ErrorCode::DigestMismatch));
        }
        if let Some(resolver) = key_resolver {
            let Some(envelope) = &header.envelope else {
                return Err(Error::terminal(
                    ErrorCode::AuthorizationFailed,
                    Stage::Validation,
                ));
            };
            verify_snapshot_envelope_binding(
                envelope,
                SnapshotBinding {
                    epoch: Some(header.epoch),
                    prev_state_root: &header.prev_state_root,
                    delta_merkle_root: &header.delta_merkle_root,
                    next_state_root: &header.next_state_root,
                    snapshot_cid: &header.snapshot_cid,
                },
                resolver,
                min_signers.max(1),
            )?;
        } else if min_signers > 0 {
            return Err(Error::terminal(
                ErrorCode::AuthorizationFailed,
                Stage::Validation,
            ));
        }
        cursor = header.next_state_root;
        steps += 1;
        if cursor == target_proof.prev_state_root {
            return Ok(SnapshotApplyStatus::Advance {
                steps_verified: steps + 1,
            });
        }
        if cursor == target_proof.next_state_root
            && header.prev_state_root == target_proof.prev_state_root
            && header.snapshot_cid == target_proof.snapshot_cid
        {
            return Ok(SnapshotApplyStatus::Advance {
                steps_verified: steps,
            });
        }
    }

    if cursor == target_proof.prev_state_root {
        return Ok(SnapshotApplyStatus::Advance {
            steps_verified: steps + 1,
        });
    }
    Err(validation(ErrorCode::StateRollback))
}

/// Verifies either a direct snapshot transition, an idempotent replay, or a
/// continuous signed [`SnapshotTransitionHeader`] chain (`R_0 -> R_1 -> ... -> R_k`)
/// where each header and the target proof are verified against their own
/// authoritative epoch policy (`R4-P0-03`).
pub fn verify_snapshot_header_chain_with_epoch_policy(
    headers: &[SnapshotTransitionHeader],
    target_proof: &SnapshotConsistencyProof,
    target_epoch: u64,
    local_state_root: &[u8; 32],
    resolve_epoch_policy: &dyn Fn(u64) -> Option<SnapshotEpochPolicy>,
) -> Result<SnapshotApplyStatus, Error> {
    let target_policy = resolve_epoch_policy(target_epoch)
        .ok_or_else(|| Error::terminal(ErrorCode::AuthorizationFailed, Stage::Validation))?;
    target_policy.validate()?;
    let target_resolver = |key_id: &str| target_policy.resolve(key_id);
    verify_snapshot_proof_integrity(
        target_proof,
        Some(target_epoch),
        Some(&target_resolver),
        target_policy.min_signers,
    )?;

    if target_proof.next_state_root == *local_state_root {
        return Ok(SnapshotApplyStatus::AlreadyApplied);
    }
    if target_proof.prev_state_root == *local_state_root {
        return Ok(SnapshotApplyStatus::Advance { steps_verified: 1 });
    }
    if headers.is_empty() {
        return Err(validation(ErrorCode::StateRollback));
    }

    let start_idx = if let Some(idx) = headers
        .iter()
        .position(|h| h.prev_state_root == *local_state_root)
    {
        idx
    } else if let Some(idx) = headers
        .iter()
        .position(|h| h.next_state_root == *local_state_root)
    {
        idx + 1
    } else {
        return Err(validation(ErrorCode::StateRollback));
    };

    let mut cursor = *local_state_root;
    let mut steps = 0_usize;
    for header in &headers[start_idx..] {
        if header.prev_state_root != cursor {
            return Err(validation(ErrorCode::StateRollback));
        }
        if !header.delta_cids.is_empty()
            && compute_merkle_root(&header.delta_cids) != header.delta_merkle_root
        {
            return Err(validation(ErrorCode::DigestMismatch));
        }
        let expected_next = compute_next_state_root(
            &header.prev_state_root,
            &header.delta_merkle_root,
            &header.snapshot_cid,
        );
        if expected_next != header.next_state_root {
            return Err(validation(ErrorCode::DigestMismatch));
        }
        let hdr_policy = resolve_epoch_policy(header.epoch)
            .ok_or_else(|| Error::terminal(ErrorCode::AuthorizationFailed, Stage::Validation))?;
        hdr_policy.validate()?;
        let Some(envelope) = &header.envelope else {
            return Err(Error::terminal(
                ErrorCode::AuthorizationFailed,
                Stage::Validation,
            ));
        };
        let hdr_resolver = |key_id: &str| hdr_policy.resolve(key_id);
        verify_snapshot_envelope_binding(
            envelope,
            SnapshotBinding {
                epoch: Some(header.epoch),
                prev_state_root: &header.prev_state_root,
                delta_merkle_root: &header.delta_merkle_root,
                next_state_root: &header.next_state_root,
                snapshot_cid: &header.snapshot_cid,
            },
            &hdr_resolver,
            hdr_policy.min_signers,
        )?;
        cursor = header.next_state_root;
        steps += 1;
        if cursor == target_proof.prev_state_root {
            return Ok(SnapshotApplyStatus::Advance {
                steps_verified: steps + 1,
            });
        }
        if cursor == target_proof.next_state_root
            && header.prev_state_root == target_proof.prev_state_root
            && header.snapshot_cid == target_proof.snapshot_cid
        {
            return Ok(SnapshotApplyStatus::Advance {
                steps_verified: steps,
            });
        }
    }

    if cursor == target_proof.prev_state_root {
        return Ok(SnapshotApplyStatus::Advance {
            steps_verified: steps + 1,
        });
    }
    Err(validation(ErrorCode::StateRollback))
}

// ============================================================================
// 9. Encoding Helpers (Zero Extra Deps)
// ============================================================================

/// Encodes bytes as lowercase hexadecimal.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a hexadecimal string into bytes.
pub fn decode_hex(input: &str) -> Result<Vec<u8>, Error> {
    if !input.len().is_multiple_of(2) {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Decodes a 64-char hex digest into `[u8; 32]`.
pub fn decode_hex_32(input: &str) -> Result<[u8; 32], Error> {
    let bytes = decode_hex(input)?;
    bytes
        .try_into()
        .map_err(|_| validation(ErrorCode::InvalidRepresentation))
}

/// Encodes bytes as standard RFC 4648 padded Base64.
#[must_use]
pub fn encode_standard_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    match bytes.len() - i {
        1 => {
            let n = (bytes[i] as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Encodes bytes as unpadded URL-safe Base64 (RFC 4648 §5).
#[must_use]
pub fn encode_base64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }
    match bytes.len() - i {
        1 => {
            let n = (bytes[i] as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        }
        2 => {
            let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

/// Decodes standard or URL-safe Base64 (with or without `=` padding).
pub fn decode_base64(input: &str) -> Result<Vec<u8>, Error> {
    let trimmed = input.trim_end_matches('=');
    let bytes = trimmed.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(validation(ErrorCode::InvalidRepresentation));
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let a = b64_val(bytes[i])?;
        let b = b64_val(bytes[i + 1])?;
        let c = b64_val(bytes[i + 2])?;
        let d = b64_val(bytes[i + 3])?;
        let n = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    match bytes.len() - i {
        2 => {
            let a = b64_val(bytes[i])?;
            let b = b64_val(bytes[i + 1])?;
            let n = ((a as u32) << 18) | ((b as u32) << 12);
            out.push(((n >> 16) & 0xff) as u8);
        }
        3 => {
            let a = b64_val(bytes[i])?;
            let b = b64_val(bytes[i + 1])?;
            let c = b64_val(bytes[i + 2])?;
            let n = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        }
        _ => {}
    }
    Ok(out)
}

fn decode_sig_bytes(sig: &str) -> Result<Vec<u8>, Error> {
    if sig.len() == crate::provider::ML_DSA_87_SIGNATURE_BYTES * 2
        && sig.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return decode_hex(sig);
    }
    decode_base64(sig)
}

fn merkle_leaf_hash(leaf: &[u8; 32]) -> [u8; 32] {
    let mut input = [0_u8; 33];
    input[0] = MERKLE_LEAF_PREFIX;
    input[1..].copy_from_slice(leaf);
    RustCryptoProvider.sha256(&input)
}

fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut input = [0_u8; 65];
    input[0] = MERKLE_NODE_PREFIX;
    input[1..33].copy_from_slice(left);
    input[33..65].copy_from_slice(right);
    RustCryptoProvider.sha256(&input)
}

fn write_jcs_value(value: &Value, out: &mut String, depth: usize) -> Result<(), Error> {
    if depth > 64 {
        return Err(Error::terminal(
            ErrorCode::BoundExceeded,
            Stage::Representation,
        ));
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                if !(MIN_SAFE_JCS_INTEGER..=MAX_SAFE_JCS_INTEGER).contains(&i) {
                    return Err(Error::terminal(
                        ErrorCode::BoundExceeded,
                        Stage::Representation,
                    ));
                }
                out.push_str(&i.to_string());
            } else if let Some(u) = num.as_u64() {
                if u > MAX_SAFE_JCS_INTEGER as u64 {
                    return Err(Error::terminal(
                        ErrorCode::BoundExceeded,
                        Stage::Representation,
                    ));
                }
                out.push_str(&u.to_string());
            } else {
                return Err(repr_non_canonical());
            }
        }
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_value(item, out, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, key) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_string(key, out);
                out.push(':');
                write_jcs_value(&map[key], out, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use core::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    const fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > 64 {
            return Err(Error::terminal(
                ErrorCode::BoundExceeded,
                Stage::Representation,
            ));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.expect_literal(b"null", Value::Null),
            Some(b't') => self.expect_literal(b"true", Value::Bool(true)),
            Some(b'f') => self.expect_literal(b"false", Value::Bool(false)),
            Some(b'"') => self
                .parse_string()
                .map(|s| Value::String(s.nfc().collect())),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'-' | b'0'..=b'9') => self.parse_integer(),
            _ => Err(repr_invalid()),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: Value) -> Result<Value, Error> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(repr_invalid())
        }
    }

    fn parse_string(&mut self) -> Result<String, Error> {
        if self.peek() != Some(b'"') {
            return Err(repr_invalid());
        }
        let start = self.pos;
        self.pos += 1;
        while let Some(b) = self.peek() {
            if b == b'\\' {
                self.pos += 2;
                if self.pos > self.bytes.len() {
                    return Err(repr_invalid());
                }
            } else if b == b'"' {
                self.pos += 1;
                let slice = &self.bytes[start..self.pos];
                return serde_json::from_slice(slice).map_err(|_| repr_invalid());
            } else if b < 0x20 {
                return Err(repr_invalid());
            } else {
                self.pos += 1;
            }
        }
        Err(repr_invalid())
    }

    fn parse_integer(&mut self) -> Result<Value, Error> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(repr_invalid()),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(repr_non_canonical());
        }
        let raw = core::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| repr_invalid())?;
        if raw == "-0" {
            return Ok(Value::Number(0_i64.into()));
        }
        let parsed: i64 = raw
            .parse()
            .map_err(|_| Error::terminal(ErrorCode::BoundExceeded, Stage::Representation))?;
        if !(MIN_SAFE_JCS_INTEGER..=MAX_SAFE_JCS_INTEGER).contains(&parsed) {
            return Err(Error::terminal(
                ErrorCode::BoundExceeded,
                Stage::Representation,
            ));
        }
        Ok(Value::Number(parsed.into()))
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, Error> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(repr_invalid()),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, Error> {
        self.pos += 1;
        let mut map = Map::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            let raw_key = self.parse_string()?;
            let nfc_key: String = raw_key.nfc().collect();
            if map.contains_key(&nfc_key) {
                return Err(repr_non_canonical());
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(repr_invalid());
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            map.insert(nfc_key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                _ => return Err(repr_invalid()),
            }
        }
    }
}

const fn hex_nibble(b: u8) -> Result<u8, Error> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(validation(ErrorCode::InvalidRepresentation)),
    }
}

const fn b64_val(b: u8) -> Result<u8, Error> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' | b'-' => Ok(62),
        b'/' | b'_' => Ok(63),
        _ => Err(validation(ErrorCode::InvalidRepresentation)),
    }
}

const fn repr_invalid() -> Error {
    Error::terminal(ErrorCode::InvalidRepresentation, Stage::Representation)
}

const fn repr_non_canonical() -> Error {
    Error::terminal(ErrorCode::NonCanonicalRepresentation, Stage::Representation)
}

const fn validation(code: ErrorCode) -> Error {
    Error::terminal(code, Stage::Validation)
}
