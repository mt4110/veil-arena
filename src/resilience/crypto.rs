use super::schema::{DOMAIN_SEPARATOR, ReceiptEnvelope, ReceiptPayload, SIGNATURE_ALGORITHM};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;

pub fn hex_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(input: &str) -> Result<Vec<u8>, String> {
    if !input.len().is_multiple_of(2) {
        return Err("hex string length must be even".into());
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (chunks, _) = bytes.as_chunks::<2>();
    for chunk in chunks {
        let hi = nibble(chunk[0])?;
        let lo = nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err("hex string must contain lowercase hexadecimal digits".into()),
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

pub fn canonical_json(value: &Value) -> String {
    serde_json::to_string(&sort_value(value)).expect("serializing valid JSON value cannot fail")
}

fn sort_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), sort_value(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_value).collect()),
        other => other.clone(),
    }
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut file = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
    let mut buf = [0u8; N];
    file.read_exact(&mut buf)
        .map_err(|e| format!("read /dev/urandom: {e}"))?;
    Ok(buf)
}

pub fn generate_keypair() -> Result<(SigningKey, VerifyingKey), String> {
    let seed = random_bytes::<32>()?;
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    Ok((signing, verifying))
}

pub fn generate_nonce_hex() -> Result<String, String> {
    Ok(hex_encode(&random_bytes::<16>()?))
}

#[cfg(test)]
pub fn keypair_from_seed_hex(seed_hex: &str) -> Result<(SigningKey, VerifyingKey), String> {
    let bytes = hex_decode(seed_hex)?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "ed25519 seed must be 32 bytes".to_owned())?;
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    Ok((signing, verifying))
}

pub fn signing_bytes(payload: &ReceiptPayload) -> Vec<u8> {
    let canonical = canonical_json(&payload.to_json());
    let mut msg = Vec::with_capacity(DOMAIN_SEPARATOR.len() + canonical.len());
    msg.extend_from_slice(DOMAIN_SEPARATOR);
    msg.extend_from_slice(canonical.as_bytes());
    msg
}

pub fn sign_receipt(signing_key: &SigningKey, payload: ReceiptPayload) -> ReceiptEnvelope {
    let msg = signing_bytes(&payload);
    let signature = signing_key.sign(&msg);
    let verifying = signing_key.verifying_key();
    ReceiptEnvelope {
        algorithm: SIGNATURE_ALGORITHM.to_owned(),
        public_key_hex: hex_encode(verifying.as_bytes()),
        signature_hex: hex_encode(&signature.to_bytes()),
        payload,
    }
}

pub fn envelope_digest_hex(envelope: &ReceiptEnvelope) -> String {
    sha256_hex(canonical_json(&envelope.to_json()).as_bytes())
}

pub fn verify_receipt_signature(envelope: &ReceiptEnvelope) -> Result<(), String> {
    if envelope.algorithm != SIGNATURE_ALGORITHM {
        return Err(format!("unsupported algorithm: {}", envelope.algorithm));
    }
    let pk_bytes: [u8; 32] = hex_decode(&envelope.public_key_hex)?
        .try_into()
        .map_err(|_| "public_key_hex must be 32 bytes".to_owned())?;
    let sig_bytes: [u8; 64] = hex_decode(&envelope.signature_hex)?
        .try_into()
        .map_err(|_| "signature_hex must be 64 bytes".to_owned())?;
    let verifying = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "invalid public key")?;
    let signature = Signature::from_bytes(&sig_bytes);
    let msg = signing_bytes(&envelope.payload);
    verifying
        .verify_strict(&msg, &signature)
        .map_err(|_| "ed25519 strict signature verification failed".to_owned())
}
