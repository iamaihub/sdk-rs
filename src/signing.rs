#![cfg(feature = "signing")]

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{pkcs8::DecodePrivateKey, SigningKey, Signer};
use hkdf::Hkdf;
use ml_dsa::{MlDsa65, SigningKey as MldsaKey, Signer as _};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};

const MLDSA_INFO: &[u8] = b"dai-mldsa65-v1";

use crate::types::{KeyPair, DAITx};

// ── DER prefixes for Ed25519 PEM ──────────────────────────────────────────────
//
// PKCS8 private key DER prefix (16 bytes) + 32-byte seed = 48-byte DER
const PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
    0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
// SPKI public key DER prefix (12 bytes) + 32-byte public key = 44-byte DER
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
    0x70, 0x03, 0x21, 0x00,
];

// ── PEM helpers ───────────────────────────────────────────────────────────────

fn pem_encode(der: &[u8], type_str: &str) -> String {
    let b64 = B64.encode(der);
    let lines: String = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    format!("-----BEGIN {type_str}-----\n{lines}\n-----END {type_str}-----\n")
}

fn private_key_to_pem(key: &SigningKey) -> String {
    let seed: &[u8; 32] = key.as_bytes();
    let mut der = [0u8; 48];
    der[..16].copy_from_slice(&PKCS8_PREFIX);
    der[16..].copy_from_slice(seed);
    pem_encode(&der, "PRIVATE KEY")
}

pub(crate) fn public_key_to_pem(key: &ed25519_dalek::VerifyingKey) -> String {
    let pub_bytes = key.to_bytes();
    let mut der = [0u8; 44];
    der[..12].copy_from_slice(&SPKI_PREFIX);
    der[12..].copy_from_slice(&pub_bytes);
    pem_encode(&der, "PUBLIC KEY")
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

// ── Key generation ─────────────────────────────────────────────────────────

/// SPKI PEM public key for a PKCS8 PEM private key.
pub(crate) fn public_pem_from_private(private_key_pem: &str) -> Result<String, Box<dyn std::error::Error>> {
    let signing_key = SigningKey::from_pkcs8_pem(private_key_pem)
        .map_err(|e| format!("failed to decode PKCS8 PEM: {e}"))?;
    Ok(public_key_to_pem(&signing_key.verifying_key()))
}

/// Derive the canonical dai address bound to an ed25519 SPKI PEM public key.
pub fn derive_address_from_signing_key(signing_public_key: &str) -> String {
    let digest = Sha256::digest(signing_public_key.as_bytes());
    format!("dai{}", bytes_to_hex(&digest)[..40].to_string())
}

/// Generate a fresh Ed25519 [`KeyPair`] (PKCS8 PEM private, SPKI PEM public).
pub fn generate_key_pair() -> Result<KeyPair, Box<dyn std::error::Error>> {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let signing_public_key = public_key_to_pem(&signing_key.verifying_key());
    Ok(KeyPair {
        signing_private_key: private_key_to_pem(&signing_key),
        signing_public_key:  signing_public_key.clone(),
        address:             derive_address_from_signing_key(&signing_public_key),
    })
}

// ── Low-level signing ──────────────────────────────────────────────────────

/// Sign arbitrary UTF-8 `message` bytes with a PKCS8 PEM private key.
/// Returns the 64-byte Ed25519 signature as standard base64.
pub fn sign_data(message: &str, private_key_pem: &str) -> Result<String, Box<dyn std::error::Error>> {
    let signing_key = SigningKey::from_pkcs8_pem(private_key_pem)
        .map_err(|e| format!("failed to decode PKCS8 PEM: {e}"))?;
    let signature = signing_key.sign(message.as_bytes());
    Ok(B64.encode(signature.to_bytes()))
}

fn derive_mldsa_seed(ed25519_seed: &[u8; 32]) -> [u8; 32] {
    // Empty salt, matching Node crypto.hkdfSync(..., Buffer.alloc(0), "dai-mldsa65-v1", 32).
    let hk = Hkdf::<Sha256>::new(Some(&[]), ed25519_seed);
    let mut out = [0u8; 32];
    hk.expand(MLDSA_INFO, &mut out).expect("32 is a valid HKDF length");
    out
}

/// Ed25519 signature plus ML-DSA-65 over the same UTF-8 message.
///
/// The ML-DSA seed is HKDF-SHA256 of the Ed25519 seed (empty salt, info
/// `dai-mldsa65-v1`). `mldsa_public_key` is the raw 1952-byte key, base64.
/// `mldsa_signature` is the raw 3309-byte signature, base64.
pub fn sign_hybrid(message: &str, private_key_pem: &str) -> Result<HybridSignature, Box<dyn std::error::Error>> {
    let signing_key = SigningKey::from_pkcs8_pem(private_key_pem)
        .map_err(|e| format!("failed to decode PKCS8 PEM: {e}"))?;
    let signature = B64.encode(signing_key.sign(message.as_bytes()).to_bytes());
    let xi = ml_dsa::Seed::from(derive_mldsa_seed(signing_key.as_bytes()));
    let sk = MldsaKey::<MlDsa65>::from_seed(&xi);
    let sig = sk.sign(message.as_bytes()).encode();
    let pk = sk.as_ref().encode();
    let pk_bytes: &[u8] = pk.as_ref();
    let sig_bytes: &[u8] = sig.as_ref();
    if pk_bytes.len() != 1952 || sig_bytes.len() != 3309 {
        return Err("unexpected ML-DSA-65 size".into());
    }
    Ok(HybridSignature {
        signature,
        mldsa_signature: B64.encode(sig_bytes),
        mldsa_public_key: B64.encode(pk_bytes),
    })
}

/// sha256 of the empty string. A channel open uses this receipt hash.
pub const EMPTY_RECEIPT_HASH: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn json_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// UTF-8 JSON the requester signs. `step_id` is not in these bytes.
/// Stars 1 or 2 set penalty 5. Any other star sets penalty 0.
pub fn feedback_sign_bytes(job_id: &str, miner_address: &str, requester_address: &str, stars: u8) -> (String, u8) {
    let penalty = if stars == 1 || stars == 2 { 5 } else { 0 };
    let bytes = format!(
        r#"{{"jobId":"{}","minerAddress":"{}","requesterAddress":"{}","stars":{},"penalty":{}}}"#,
        json_escape(job_id), json_escape(miner_address), json_escape(requester_address), stars, penalty,
    );
    (bytes, penalty)
}

/// Build a `channel-open` ledger transition.
///
/// There is no HTTP open route. The requester signs the SHA-256 hex of the
/// canonical state JSON, not the JSON. Open is seq 0, spent 0, and the empty
/// receipt hash.
pub fn open_channel(
    channel_id: &str,
    cap: i64,
    provider: &str,
    requester: &str,
    subject_kind: &str,
    subject_id: &str,
    expires: i64,
    private_key_pem: &str,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    if channel_id.len() != 64 || !channel_id.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
        return Err("channelId must be 64 hex characters".into());
    }
    if cap < 1 { return Err("cap must be an integer".into()); }
    if expires < 1 { return Err("expires must be an integer".into()); }
    let addr = |s: &str| s.len() == 43 && s.starts_with("dai") && s[3..].chars().all(|c| c.is_ascii_hexdigit());
    if !addr(provider) { return Err("provider is not a dai address".into()); }
    if !addr(requester) { return Err("requester is not a dai address".into()); }
    if provider == requester { return Err("provider and requester are the same".into()); }
    if subject_kind.is_empty() || subject_id.is_empty() { return Err("subject is required".into()); }
    let signing_key = SigningKey::from_pkcs8_pem(private_key_pem)
        .map_err(|e| format!("failed to decode PKCS8 PEM: {e}"))?;
    let public_pem = public_key_to_pem(&signing_key.verifying_key());
    if derive_address_from_signing_key(&public_pem) != requester {
        return Err("requester does not match the signing key".into());
    }
    let canonical = format!(
        r#"{{"v":1,"channelId":"{}","seq":0,"cap":{},"spent":0,"receiptHash":"{}","provider":"{}","requester":"{}","subject":{{"kind":"{}","id":"{}"}},"expires":{}}}"#,
        channel_id, cap, EMPTY_RECEIPT_HASH, provider, requester,
        json_escape(subject_kind), json_escape(subject_id), expires,
    );
    let digest = bytes_to_hex(&Sha256::digest(canonical.as_bytes()));
    let signed = sign_hybrid(&digest, private_key_pem)?;
    let mut value = serde_json::from_str::<serde_json::Value>(&canonical)?;
    let obj = value.as_object_mut().ok_or("state is not an object")?;
    obj.insert("type".into(), serde_json::Value::String("channel-open".into()));
    obj.insert("signingPublicKey".into(), serde_json::Value::String(public_pem));
    obj.insert("signature".into(), serde_json::Value::String(signed.signature));
    obj.insert("mldsaSignature".into(), serde_json::Value::String(signed.mldsa_signature));
    obj.insert("mldsaPublicKey".into(), serde_json::Value::String(signed.mldsa_public_key));
    Ok(value)
}

#[derive(Debug, Clone)]
pub struct HybridSignature {
    pub signature: String,
    pub mldsa_signature: String,
    pub mldsa_public_key: String,
}

/// Create the registration proof: sign the wallet address, return base64.
pub fn create_signing_proof(wallet_address: &str, private_key_pem: &str) -> Result<String, Box<dyn std::error::Error>> {
    sign_data(wallet_address, private_key_pem)
}

/// Create the rotation proof required to replace an existing registered key.
pub fn create_rotation_proof(
    address: &str,
    new_signing_public_key: &str,
    existing_private_key_pem: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let payload = format!(
        r#"{{"action":"rotate-key","address":{},"newSigningPublicKey":{}}}"#,
        serde_json::to_string(address).unwrap(),
        serde_json::to_string(new_signing_public_key).unwrap(),
    );
    sign_data(&payload, existing_private_key_pem)
}

// ── OpenAPI instruction ───────────────────────────────────────────────────
//
// LOCKSTEP with the node (src/core/openapi-instruction.js). One path, one
// operation, operationId set. Canonical JSON has sorted keys and joins the
// tx preimage after memo, only when present.

const MAX_OPENAPI_BYTES: usize = 8192;
const MAX_DEPTH: usize = 32;

fn reject_unsafe(s: &str, what: &str) -> Result<(), String> {
    for c in s.chars() {
        if c == '\u{2028}' || c == '\u{2029}' {
            return Err(format!("openapi {what} contains U+2028 or U+2029"));
        }
    }
    Ok(())
}

fn utf16_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ia = a.encode_utf16();
    let mut ib = b.encode_utf16();
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(x), Some(y)) if x != y => return x.cmp(&y),
            _ => {}
        }
    }
}

fn canonical_number(n: &serde_json::Number) -> Result<String, String> {
    if let Some(i) = n.as_i64() {
        return Ok(i.to_string());
    }
    if let Some(u) = n.as_u64() {
        if u > (1u64 << 53) - 1 {
            return Err("openapi integer exceeds the safe range".into());
        }
        return Ok(u.to_string());
    }
    if let Some(f) = n.as_f64() {
        if !f.is_finite() {
            return Err("openapi number must be finite".into());
        }
        if f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_991.0 {
            return Ok((f as i64).to_string());
        }
        return serde_json::to_string(&serde_json::Value::Number(n.clone())).map_err(|e| e.to_string());
    }
    Err("openapi number is not representable".into())
}

fn canonical_json(value: &serde_json::Value, depth: usize) -> Result<String, String> {
    if depth > MAX_DEPTH {
        return Err("openapi document is too deep".into());
    }
    match value {
        serde_json::Value::Null => Ok("null".into()),
        serde_json::Value::Bool(true) => Ok("true".into()),
        serde_json::Value::Bool(false) => Ok("false".into()),
        serde_json::Value::Number(n) => canonical_number(n),
        serde_json::Value::String(s) => {
            reject_unsafe(s, "string")?;
            serde_json::to_string(s).map_err(|e| e.to_string())
        }
        serde_json::Value::Array(items) => {
            let mut out = String::from("[");
            for (i, item) in items.iter().enumerate() {
                if i > 0 { out.push(','); }
                out.push_str(&canonical_json(item, depth + 1)?);
            }
            out.push(']');
            Ok(out)
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&str> = map.keys().map(|s| s.as_str()).collect();
            keys.sort_by(|a, b| utf16_cmp(a, b));
            let mut out = String::from("{");
            for (i, k) in keys.iter().enumerate() {
                reject_unsafe(k, "key")?;
                if i > 0 { out.push(','); }
                out.push_str(&serde_json::to_string(k).map_err(|e| e.to_string())?);
                out.push(':');
                out.push_str(&canonical_json(map.get(*k).unwrap(), depth + 1)?);
            }
            out.push('}');
            Ok(out)
        }
    }
}

fn version_ok(v: &str) -> bool {
    let mut parts = v.split('.');
    let major = parts.next();
    let minor = parts.next();
    let patch = parts.next();
    major == Some("3")
        && minor.map(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())).unwrap_or(false)
        && patch.map(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())).unwrap_or(false)
        && parts.next().is_none()
}

fn http_method(name: &str) -> bool {
    matches!(name, "get" | "put" | "post" | "delete" | "options" | "head" | "patch" | "trace")
}

/// Validate an OpenAPI 3 instruction. `Null` and `""` mean the field is absent.
/// A JSON string is parsed. The returned object has sorted keys.
pub fn normalize_openapi_instruction(value: &serde_json::Value) -> Result<Option<serde_json::Value>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let parsed_string;
    let doc: &serde_json::Value = if let Some(s) = value.as_str() {
        if s.is_empty() {
            return Ok(None);
        }
        parsed_string = serde_json::from_str::<serde_json::Value>(s)
            .map_err(|_| "openapi must be a JSON object".to_string())?;
        &parsed_string
    } else {
        value
    };
    let obj = doc.as_object().ok_or("openapi must be a JSON object")?;
    let version = obj.get("openapi").and_then(|v| v.as_str()).unwrap_or("");
    if !version_ok(version) {
        return Err("openapi version must be 3.x.y".into());
    }
    let info = obj.get("info").and_then(|v| v.as_object()).ok_or("openapi info is required")?;
    let title = info.get("title").and_then(|v| v.as_str()).unwrap_or("");
    let info_version = info.get("version").and_then(|v| v.as_str()).unwrap_or("");
    if title.trim().is_empty() {
        return Err("openapi info.title is required".into());
    }
    if info_version.trim().is_empty() {
        return Err("openapi info.version is required".into());
    }
    let paths = obj.get("paths").and_then(|v| v.as_object()).ok_or("openapi paths is required")?;
    if paths.len() != 1 {
        return Err("openapi instruction must have exactly one path".into());
    }
    let item = paths.values().next().and_then(|v| v.as_object()).ok_or("openapi path item must be an object")?;
    let ops: Vec<&String> = item.keys().filter(|k| http_method(k)).collect();
    if ops.len() != 1 {
        return Err("openapi instruction must have exactly one operation".into());
    }
    let op = item.get(ops[0].as_str()).and_then(|v| v.as_object()).ok_or("openapi operation must be an object")?;
    let operation_id = op.get("operationId").and_then(|v| v.as_str()).unwrap_or("");
    if operation_id.trim().is_empty() {
        return Err("openapi operationId is required".into());
    }
    if let Some(servers) = obj.get("servers").filter(|v| !v.is_null()) {
        let list = servers.as_array().ok_or("openapi servers must be an array")?;
        for server in list {
            let url = server.as_object().and_then(|s| s.get("url")).and_then(|u| u.as_str()).unwrap_or("");
            if url.is_empty() {
                return Err("openapi servers entries must include a url".into());
            }
        }
    }
    let canonical = canonical_json(doc, 0)?;
    if canonical.len() > MAX_OPENAPI_BYTES {
        return Err("openapi instruction exceeds 8192 bytes".into());
    }
    serde_json::from_str(&canonical).map(Some).map_err(|e| e.to_string())
}

fn openapi_fragment(openapi: Option<&serde_json::Value>) -> Result<String, String> {
    let Some(value) = openapi else { return Ok(String::new()) };
    let Some(norm) = normalize_openapi_instruction(value)? else { return Ok(String::new()) };
    Ok(format!(r#","openapi":{}"#, canonical_json(&norm, 0)?))
}

fn tx_canonical(
    from: &str, to: &str, amount: i64, fee: i64, nonce: i64, timestamp: i64, memo: &str,
    openapi: Option<&serde_json::Value>, currency: Option<&str>,
) -> Result<String, String> {
    let currency_part = match currency {
        Some(c) if c != "DAI" => format!(r#","currency":{}"#, serde_json::to_string(c).unwrap()),
        _ => String::new(),
    };
    Ok(format!(
        r#"{{"from":{},"to":{},"amount":{},"fee":{},"nonce":{},"timestamp":{},"memo":{}{}{}}}"#,
        serde_json::to_string(from).unwrap(),
        serde_json::to_string(to).unwrap(),
        amount, fee, nonce, timestamp,
        serde_json::to_string(memo).unwrap(),
        openapi_fragment(openapi)?,
        currency_part,
    ))
}

// ── Transaction hash ──────────────────────────────────────────────────────

/// SHA-256 of the canonical JSON payload, returned as a lowercase hex string.
pub fn compute_tx_hash(from: &str, to: &str, amount: i64, fee: i64, nonce: i64, timestamp: i64, memo: &str) -> String {
    compute_tx_hash_with_currency(from, to, amount, fee, nonce, timestamp, memo, None)
}

/// Currency-aware tx hash. LOCKSTEP with the node: `currency` joins the
/// preimage after `memo` ONLY when non-DAI — a DAI tx hashes byte-identically
/// to the historical shape.
#[allow(clippy::too_many_arguments)]
pub fn compute_tx_hash_with_currency(from: &str, to: &str, amount: i64, fee: i64, nonce: i64, timestamp: i64, memo: &str, currency: Option<&str>) -> String {
    let canonical = tx_canonical(from, to, amount, fee, nonce, timestamp, memo, None, currency).unwrap();
    bytes_to_hex(&Sha256::digest(canonical.as_bytes()))
}

/// Hash a transfer that carries an OpenAPI instruction. `currency` still joins
/// last, and only when non-DAI.
pub fn compute_tx_hash_with_openapi(
    from: &str, to: &str, amount: i64, fee: i64, nonce: i64, timestamp: i64, memo: &str,
    openapi: Option<&serde_json::Value>, currency: Option<&str>,
) -> Result<String, String> {
    let canonical = tx_canonical(from, to, amount, fee, nonce, timestamp, memo, openapi, currency)?;
    Ok(bytes_to_hex(&Sha256::digest(canonical.as_bytes())))
}

/// Decimals for an on-chain asset (mirror of the node's /api/assets registry).
pub fn decimals_of(currency: Option<&str>) -> u32 {
    match currency {
        Some("aiGEL") | Some("aiKGS") | Some("aiAMD") | Some("aiETB") | Some("aiBTN") => 2,
        _ => 9,
    }
}

// ── Job IDs ────────────────────────────────────────────────────────────────

/// Generate a client-side job id (`job-<millis>-<8 random hex chars>`), matching
/// the shape the node itself would generate if `id` were omitted from the request.
/// Fee-required jobs must fix the id before signing, since the payment proof is
/// bound to it.
pub fn generate_job_id() -> String {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let mut suffix = [0u8; 4];
    OsRng.fill_bytes(&mut suffix);
    format!("job-{}-{}", millis, bytes_to_hex(&suffix))
}

// ── Job fee payment ────────────────────────────────────────────────────────

/// Compute the canonical payment hash for a job fee. Binds the fee to one
/// specific job + miner + amount + nonce, so a signature over it can't be
/// replayed against a different job or a higher budget. Must byte-for-byte
/// match the node's own `computeJobPaymentHash`.
pub fn compute_job_payment_hash(
    job_id: &str,
    requester_address: &str,
    miner_address: &str,
    amount: i64,
    nonce: i64,
) -> String {
    compute_job_payment_hash_with_currency(job_id, requester_address, miner_address, amount, nonce, None)
}

/// Currency-aware job payment hash. LOCKSTEP with the node: `currency` is the
/// SIXTH key ONLY when non-DAI.
pub fn compute_job_payment_hash_with_currency(
    job_id: &str,
    requester_address: &str,
    miner_address: &str,
    amount: i64,
    nonce: i64,
    currency: Option<&str>,
) -> String {
    let currency_part = match currency {
        Some(c) if c != "DAI" => format!(r#","currency":{}"#, serde_json::to_string(c).unwrap()),
        _ => String::new(),
    };
    let canonical = format!(
        r#"{{"jobId":{},"requesterAddress":{},"minerAddress":{},"amount":{},"nonce":{}{}}}"#,
        serde_json::to_string(job_id).unwrap(),
        serde_json::to_string(requester_address).unwrap(),
        serde_json::to_string(miner_address).unwrap(),
        amount, nonce,
        currency_part,
    );
    let digest = Sha256::digest(canonical.as_bytes());
    bytes_to_hex(&digest)
}

/// A signed job-fee payment. Serialized straight into `paymentTx`.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobPayment {
    pub tx_hash: String,
    pub signature: String,
    pub mldsa_signature: String,
    pub mldsa_public_key: String,
}

/// Sign a fee payment authorizing a fee-required job (skill execution, or a
/// model/dataset compute job). The result goes in the `paymentTx` field of a
/// `POST /job` request — the node verifies both signatures and debits the
/// requester's balance before it will run the job.
pub fn sign_job_payment(
    job_id: &str,
    requester_address: &str,
    miner_address: &str,
    amount: i64,
    nonce: i64,
    private_key_pem: &str,
) -> Result<JobPayment, Box<dyn std::error::Error>> {
    let tx_hash = compute_job_payment_hash(job_id, requester_address, miner_address, amount, nonce);
    let signed = sign_hybrid(&tx_hash, private_key_pem)?;
    Ok(JobPayment {
        tx_hash,
        signature: signed.signature,
        mldsa_signature: signed.mldsa_signature,
        mldsa_public_key: signed.mldsa_public_key,
    })
}

// ── Transaction building ──────────────────────────────────────────────────

/// Build an unsigned [`DAITx`]. `amount_dai` is in whole DAI (1 DAI = 1e9 μDAI).
pub fn build_transfer(from: &str, to: &str, amount_dai: f64, nonce: i64, fee: i64, memo: &str) -> Result<DAITx, Box<dyn std::error::Error>> {
    if amount_dai <= 0.0 {
        return Err("amount_dai must be positive".into());
    }
    let amount = (amount_dai * 1_000_000_000.0).round() as i64;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as i64;
    Ok(DAITx {
        from: from.to_owned(), to: to.to_owned(),
        amount, fee, nonce, timestamp,
        memo: memo.to_owned(),
        openapi: None,
        currency: None,
        tx_hash: None, signature: None, signing_public_key: None,
        mldsa_public_key: None, mldsa_signature: None,
    })
}

/// Build an unsigned [`DAITx`] that carries an OpenAPI instruction.
pub fn build_transfer_with_openapi(
    from: &str, to: &str, amount_dai: f64, nonce: i64, fee: i64, memo: &str,
    openapi: &serde_json::Value,
) -> Result<DAITx, Box<dyn std::error::Error>> {
    let mut tx = build_transfer(from, to, amount_dai, nonce, fee, memo)?;
    tx.openapi = Some(
        normalize_openapi_instruction(openapi)?
            .ok_or("openapi instruction is empty")?,
    );
    Ok(tx)
}

/// Build an unsigned [`DAITx`] denominated in a stablecoin. `amount` is in the
/// asset's DISPLAY units (e.g. 12.50 aiGEL → 1250 raw at 2 decimals).
pub fn build_transfer_with_currency(from: &str, to: &str, amount_display: f64, nonce: i64, fee: i64, memo: &str, currency: &str) -> Result<DAITx, Box<dyn std::error::Error>> {
    if amount_display <= 0.0 {
        return Err("amount must be positive".into());
    }
    let cur = if currency == "DAI" { None } else { Some(currency.to_owned()) };
    let amount = (amount_display * 10f64.powi(decimals_of(cur.as_deref()) as i32)).round() as i64;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as i64;
    Ok(DAITx {
        from: from.to_owned(), to: to.to_owned(),
        amount, fee, nonce, timestamp,
        memo: memo.to_owned(),
        openapi: None,
        currency: cur,
        tx_hash: None, signature: None, signing_public_key: None,
        mldsa_public_key: None, mldsa_signature: None,
    })
}

// ── Transaction signing ───────────────────────────────────────────────────

/// Sign a [`DAITx`], filling in `tx_hash`, `signature`, and `signing_public_key`.
pub fn sign_transaction(tx: &DAITx, private_key_pem: &str) -> Result<DAITx, Box<dyn std::error::Error>> {
    let signing_key = SigningKey::from_pkcs8_pem(private_key_pem)
        .map_err(|e| format!("failed to decode PKCS8 PEM: {e}"))?;

    let tx_hash = compute_tx_hash_with_openapi(
        &tx.from, &tx.to, tx.amount, tx.fee, tx.nonce, tx.timestamp, &tx.memo,
        tx.openapi.as_ref(), tx.currency.as_deref(),
    )?;
    let signed = sign_hybrid(&tx_hash, private_key_pem)?;
    let public_pem = public_key_to_pem(&signing_key.verifying_key());

    Ok(DAITx {
        tx_hash: Some(tx_hash),
        signature: Some(signed.signature),
        signing_public_key: Some(public_pem),
        mldsa_public_key: Some(signed.mldsa_public_key),
        mldsa_signature: Some(signed.mldsa_signature),
        from: tx.from.clone(), to: tx.to.clone(),
        amount: tx.amount, fee: tx.fee, nonce: tx.nonce, timestamp: tx.timestamp,
        memo: tx.memo.clone(),
        openapi: tx.openapi.clone(),
        currency: tx.currency.clone(),
    })
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{pkcs8::DecodePublicKey, Verifier, VerifyingKey};

    #[test]
    fn open_channel_signs_the_state_hash() {
        let kp = generate_key_pair().unwrap();
        let provider = format!("dai{}", "ab".repeat(20));
        let opened = open_channel(
            &"cd".repeat(32), 1_000_000_000, &provider, &kp.address,
            "program", "chess-1", 500, &kp.signing_private_key,
        ).unwrap();
        assert_eq!(opened["type"], "channel-open");
        assert_eq!(opened["seq"], 0);
        assert_eq!(opened["spent"], 0);
        assert_eq!(opened["receiptHash"], EMPTY_RECEIPT_HASH);
        let canonical = format!(
            r#"{{"v":1,"channelId":"{}","seq":0,"cap":1000000000,"spent":0,"receiptHash":"{}","provider":"{}","requester":"{}","subject":{{"kind":"program","id":"chess-1"}},"expires":500}}"#,
            "cd".repeat(32), EMPTY_RECEIPT_HASH, provider, kp.address,
        );
        let digest = bytes_to_hex(&Sha256::digest(canonical.as_bytes()));
        let vk = VerifyingKey::from_public_key_pem(opened["signingPublicKey"].as_str().unwrap()).unwrap();
        let sig_bytes = B64.decode(opened["signature"].as_str().unwrap()).unwrap();
        let sig = ed25519_dalek::Signature::from_slice(&sig_bytes).unwrap();
        vk.verify(digest.as_bytes(), &sig).unwrap();
        assert!(vk.verify(canonical.as_bytes(), &sig).is_err());
        let (low, penalty) = feedback_sign_bytes("j", "daiM", "daiR", 2);
        assert_eq!(penalty, 5);
        assert!(!low.contains("stepId"));
        let (_, neutral) = feedback_sign_bytes("j", "daiM", "daiR", 3);
        assert_eq!(neutral, 0);
    }

    #[test]
    fn generate_key_pair_returns_valid_pem_strings() {
        let kp = generate_key_pair().unwrap();
        assert!(kp.signing_private_key.contains("-----BEGIN PRIVATE KEY-----"));
        assert!(kp.signing_public_key.contains("-----BEGIN PUBLIC KEY-----"));
        assert!(kp.address.starts_with("dai"));
        assert_eq!(kp.address, derive_address_from_signing_key(&kp.signing_public_key));
    }

    #[test]
    fn generate_key_pair_produces_different_keys_each_call() {
        let kp1 = generate_key_pair().unwrap();
        let kp2 = generate_key_pair().unwrap();
        assert_ne!(kp1.signing_private_key, kp2.signing_private_key);
    }

    #[test]
    fn sign_data_returns_64_byte_signature() {
        let kp = generate_key_pair().unwrap();
        let sig = sign_data("hello world", &kp.signing_private_key).unwrap();
        let bytes = B64.decode(&sig).unwrap();
        assert_eq!(bytes.len(), 64);
    }

    #[test]
    fn sign_data_is_deterministic() {
        let kp = generate_key_pair().unwrap();
        let s1 = sign_data("msg", &kp.signing_private_key).unwrap();
        let s2 = sign_data("msg", &kp.signing_private_key).unwrap();
        assert_eq!(s1, s2);
    }

    #[test]
    fn sign_data_differs_for_different_messages() {
        let kp = generate_key_pair().unwrap();
        let s1 = sign_data("A", &kp.signing_private_key).unwrap();
        let s2 = sign_data("B", &kp.signing_private_key).unwrap();
        assert_ne!(s1, s2);
    }

    #[test]
    fn create_signing_proof_equals_sign_data_of_address() {
        let kp = generate_key_pair().unwrap();
        let addr = "dai_test_address";
        assert_eq!(
            create_signing_proof(addr, &kp.signing_private_key).unwrap(),
            sign_data(addr, &kp.signing_private_key).unwrap()
        );
    }

    #[test]
    fn sign_data_verifies_with_public_key() {
        use ed25519_dalek::Signature;
        let kp = generate_key_pair().unwrap();
        let sig_b64 = sign_data("verify me", &kp.signing_private_key).unwrap();
        let sig_bytes = B64.decode(&sig_b64).unwrap();
        let vk = VerifyingKey::from_public_key_pem(&kp.signing_public_key).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        vk.verify(b"verify me", &sig).expect("signature must be valid");
    }

    #[test]
    fn compute_tx_hash_returns_64_char_hex() {
        let h = compute_tx_hash("daiA", "daiB", 1_000_000_000, 0, 1, 1_700_000_000_000, "");
        assert_eq!(h.len(), 64);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn compute_tx_hash_is_deterministic() {
        let h1 = compute_tx_hash("daiA", "daiB", 1_000_000_000, 0, 1, 1_700_000_000_000, "");
        let h2 = compute_tx_hash("daiA", "daiB", 1_000_000_000, 0, 1, 1_700_000_000_000, "");
        assert_eq!(h1, h2);
    }

    #[test]
    fn compute_tx_hash_differs_for_different_amounts() {
        let h1 = compute_tx_hash("daiA", "daiB", 1_000_000_000, 0, 1, 1_700_000_000_000, "");
        let h2 = compute_tx_hash("daiA", "daiB", 2_000_000_000, 0, 1, 1_700_000_000_000, "");
        assert_ne!(h1, h2);
    }

    /// Fixed value computed by the node's own algorithm — `crypto.createHash('sha256')
    /// .update(JSON.stringify({from,to,amount,fee,nonce,timestamp,memo})).digest('hex')` —
    /// for these exact inputs. The node recomputes and verifies this hash server-side
    /// (WalletManager.applyTransaction), so any mismatch here means real transactions
    /// built by this crate would be silently rejected.
    #[test]
    fn compute_tx_hash_matches_node_reference_value() {
        let h = compute_tx_hash("daiA", "daiB", 1_000_000_000, 5, 3, 1_700_000_000_000, "hello");
        assert_eq!(h, "935a2c2bc7a3ed2419d2001b834dbfd7a54d3a3bbb0223664b6f87c15cbf0968");
    }

    #[test]
    fn openapi_instruction_hashes_after_memo_with_sorted_keys() {
        let messy = serde_json::json!({
            "servers": [{"url": "https://agent.example/v1"}],
            "openapi": "3.0.3",
            "info": {"version": "1", "title": "Bridge DAI"},
            "paths": {
                "/bridge": {
                    "post": {
                        "x-request": {"hops": 2, "dryRun": false, "chain": "solana", "amount": "1.5"},
                        "operationId": "bridgeTransfer"
                    }
                }
            }
        });
        let h = compute_tx_hash_with_openapi(
            "daiA", "daiB", 1_000_000_000, 0, 1, 1_700_000_000_000, "", Some(&messy), None,
        ).unwrap();
        assert_eq!(h, "1756b59d80144cf624b07ab1f4b44361809bbdb44fa14a47a4043d1e0b194371");
        let plain = compute_tx_hash("daiA", "daiB", 1_000_000_000, 0, 1, 1_700_000_000_000, "");
        let absent = compute_tx_hash_with_openapi(
            "daiA", "daiB", 1_000_000_000, 0, 1, 1_700_000_000_000, "", None, None,
        ).unwrap();
        assert_eq!(absent, plain);
        assert_ne!(h, plain);
        let norm = normalize_openapi_instruction(&messy).unwrap().unwrap();
        assert_eq!(norm.as_object().unwrap().keys().next().unwrap(), "info");
    }

    // ── job payment ──────────────────────────────────────────────────────────

    #[test]
    fn compute_job_payment_hash_returns_64_char_hex() {
        let h = compute_job_payment_hash("job-1", "daiA", "daiMiner", 500_000_000, 0);
        assert_eq!(h.len(), 64);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn compute_job_payment_hash_is_deterministic() {
        let h1 = compute_job_payment_hash("job-1", "daiA", "daiMiner", 500_000_000, 0);
        let h2 = compute_job_payment_hash("job-1", "daiA", "daiMiner", 500_000_000, 0);
        assert_eq!(h1, h2);
    }

    /// Fixed value computed by the node's own algorithm for these exact inputs — see
    /// `computeJobPaymentHash` in miner-node.js. The node recomputes and verifies this
    /// hash server-side before debiting the requester, so any mismatch here means real
    /// jobs submitted by this crate would be rejected outright. Same fixture used in
    /// the JS, Python, iOS, and Android SDKs.
    #[test]
    fn compute_job_payment_hash_matches_node_reference_value() {
        let h = compute_job_payment_hash("job-abc", "daiAlice", "daiMiner", 500_000_000, 3);
        assert_eq!(h, "801deeac9ce07b1931954d9e50569f8c4521c1f934fcecb00e831f172bcd46aa");
    }

    #[test]
    fn sign_job_payment_returns_tx_hash_and_signature() {
        let kp = generate_key_pair().unwrap();
        let payment = sign_job_payment(
            "job-1", "daiA", "daiMiner", 500_000_000, 0, &kp.signing_private_key,
        ).unwrap();
        assert_eq!(payment.tx_hash, compute_job_payment_hash("job-1", "daiA", "daiMiner", 500_000_000, 0));
        assert_eq!(B64.decode(&payment.signature).unwrap().len(), 64);
        assert_eq!(B64.decode(&payment.mldsa_public_key).unwrap().len(), 1952);
        assert_eq!(B64.decode(&payment.mldsa_signature).unwrap().len(), 3309);
    }

    #[test]
    fn build_transfer_converts_dai_to_μdai() {
        let tx = build_transfer("daiA", "daiB", 1.5, 3, 0, "").unwrap();
        assert_eq!(tx.amount, 1_500_000_000);
    }

    #[test]
    fn build_transfer_rejects_zero_amount() {
        assert!(build_transfer("daiA", "daiB", 0.0, 1, 0, "").is_err());
    }

    #[test]
    fn sign_transaction_fills_in_signing_fields() {
        let kp = generate_key_pair().unwrap();
        let tx = build_transfer("daiA", "daiB", 2.0, 1, 0, "").unwrap();
        let signed = sign_transaction(&tx, &kp.signing_private_key).unwrap();
        assert!(signed.tx_hash.is_some());
        assert_eq!(B64.decode(signed.signature.as_ref().unwrap()).unwrap().len(), 64);
        assert!(signed.signing_public_key.as_ref().unwrap().contains("-----BEGIN PUBLIC KEY-----"));
        assert_eq!(B64.decode(signed.mldsa_public_key.as_ref().unwrap()).unwrap().len(), 1952);
        assert_eq!(B64.decode(signed.mldsa_signature.as_ref().unwrap()).unwrap().len(), 3309);
    }

    #[test]
    fn sign_transaction_preserves_original_fields() {
        let kp = generate_key_pair().unwrap();
        let tx = build_transfer("daiA", "daiB", 3.0, 7, 500, "hello").unwrap();
        let signed = sign_transaction(&tx, &kp.signing_private_key).unwrap();
        assert_eq!(signed.from, tx.from);
        assert_eq!(signed.to, tx.to);
        assert_eq!(signed.amount, tx.amount);
        assert_eq!(signed.nonce, tx.nonce);
    }

    #[test]
    fn sign_transaction_signature_verifies() {
        use ed25519_dalek::Signature;
        let kp = generate_key_pair().unwrap();
        let tx = build_transfer("daiA", "daiB", 1.0, 1, 0, "").unwrap();
        let signed = sign_transaction(&tx, &kp.signing_private_key).unwrap();
        let sig_bytes = B64.decode(signed.signature.as_ref().unwrap()).unwrap();
        let vk = VerifyingKey::from_public_key_pem(signed.signing_public_key.as_ref().unwrap()).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        vk.verify(signed.tx_hash.as_ref().unwrap().as_bytes(), &sig)
            .expect("signature must be valid");
    }

    /// Fixed Ed25519 key (32 bytes of 0x11). The ML-DSA-65 public key must match
    /// the node, and a signature the node produced under that key must verify.
    #[test]
    fn mldsa_public_key_matches_node_and_verifies_node_signature() {
        use ml_dsa::Verifier as _;
        const PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIBERERERERERERERERERERERERERERERERERERERERER\n-----END PRIVATE KEY-----\n";
        const MSG: &str = "dai-mldsa65-v1-interop";
        const NODE_PK: &str = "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";
        const NODE_SIG: &str = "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";
        let signed = sign_hybrid(MSG, PEM).unwrap();
        assert_eq!(signed.mldsa_public_key, NODE_PK);
        let pk = B64.decode(NODE_PK).unwrap();
        let enc = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(pk.as_slice()).unwrap();
        let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&enc);
        let node_sig = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(B64.decode(NODE_SIG).unwrap().as_slice()).unwrap();
        vk.verify(MSG.as_bytes(), &node_sig).expect("node ML-DSA signature must verify");
    }
}
