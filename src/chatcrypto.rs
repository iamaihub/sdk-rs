//! chat-crypto — portable public-job chat encryption for the DAI Rust SDK.
//!
//! Public compute jobs are raced by miners the requester doesn't control, so the
//! on-chain record of the prompt/reply is sealed to the requester's X25519 key:
//!
//! ```text
//! X25519 (ECDH) -> HKDF-SHA256 -> AES-256-GCM
//! ```
//!
//! Byte-identical to the node reference (dai-miner `src/security/chat-crypto.js`,
//! verified round-trip) and the JS/Python SDKs. See CHAT-CRYPTO.md for the wire format.
//!
//! Enable with the `chatcrypto` feature.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hkdf::Hkdf;
use ml_kem::ml_kem_768::{Ciphertext, EncapsulationKey};
use ml_kem::{Decapsulate, FromSeed, KeyExport, MlKem768, TryKeyInit};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

const SEAL_INFO: &[u8] = b"dai-chat-seal-v1";
const SEAL_INFO_V2: &[u8] = b"dai-chat-seal-v2";
const SCALAR_INFO: &[u8] = b"dai-x25519-v1";
const MLKEM_INFO: &[u8] = b"dai-mlkem768-v1";

/// A sealed chat envelope (all fields base64).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedEnvelope {
    pub v: u8,
    pub alg: String,
    /// raw 32-byte ephemeral public key
    pub epk: String,
    /// v2: 1088-byte ML-KEM-768 ciphertext. Absent on v1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem: Option<String>,
    /// 12-byte IV
    pub iv: String,
    /// ciphertext || 16-byte GCM tag
    pub ct: String,
}

/// A wallet's raw 32-byte X25519 encryption keypair (base64).
#[derive(Debug, Clone)]
pub struct EncryptionKeypair {
    pub public_key_b64: String,
    pub private_key_b64: String,
    pub mlkem_public_key_b64: String,
    pub mlkem_seed_b64: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ChatCryptoError {
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("recipient X25519 pubkey must be 32 bytes")]
    BadRecipientKey,
    #[error("recipient ML-KEM-768 pubkey must be 1184 bytes")]
    BadMlkemKey,
    #[error("private scalar must be 32 bytes")]
    BadPrivateKey,
    #[error("v2 envelope needs the ML-KEM-768 seed")]
    MissingMlkemSeed,
    #[error("unsupported chat-crypto envelope")]
    BadEnvelope,
    #[error("AES-GCM decryption failed")]
    Decrypt,
}

fn to_arr32(b: &[u8]) -> Option<[u8; 32]> {
    if b.len() == 32 {
        let mut a = [0u8; 32];
        a.copy_from_slice(b);
        Some(a)
    } else {
        None
    }
}

fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm).expect("32 is a valid length");
    okm
}

fn hkdf64(ikm: &[u8], info: &[u8]) -> [u8; 64] {
    let hk = Hkdf::<Sha256>::new(Some(&[]), ikm);
    let mut okm = [0u8; 64];
    hk.expand(info, &mut okm).expect("64 is a valid length");
    okm
}

fn derive_key(shared: &[u8], recipient_pub: &[u8], epk: &[u8]) -> [u8; 32] {
    let mut salt = Vec::with_capacity(recipient_pub.len() + epk.len());
    salt.extend_from_slice(recipient_pub);
    salt.extend_from_slice(epk);
    hkdf32(shared, &salt, SEAL_INFO)
}

fn derive_key_v2(x_shared: &[u8], kem_ss: &[u8], recipient_pub: &[u8], epk: &[u8], mlkem_pub: &[u8], kem_ct: &[u8]) -> [u8; 32] {
    let mut ikm = Vec::with_capacity(x_shared.len() + kem_ss.len());
    ikm.extend_from_slice(x_shared);
    ikm.extend_from_slice(kem_ss);
    let mut salt = Vec::with_capacity(recipient_pub.len() + epk.len() + mlkem_pub.len() + kem_ct.len());
    salt.extend_from_slice(recipient_pub);
    salt.extend_from_slice(epk);
    salt.extend_from_slice(mlkem_pub);
    salt.extend_from_slice(kem_ct);
    hkdf32(&ikm, &salt, SEAL_INFO_V2)
}

/// Deterministically derive the wallet's X25519 keypair from a stable secret (its
/// ed25519 signing private key PEM), matching the node.
pub fn derive_encryption_keypair(stable_secret: &[u8]) -> EncryptionKeypair {
    let hk = Hkdf::<Sha256>::new(Some(&[]), stable_secret);
    let mut scalar = [0u8; 32];
    hk.expand(SCALAR_INFO, &mut scalar).expect("32 is a valid length");
    let secret = StaticSecret::from(scalar);
    let public = PublicKey::from(&secret);
    let mlkem_seed = hkdf64(stable_secret, MLKEM_INFO);
    let (_, ek) = MlKem768::from_seed(&mlkem_seed.into());
    EncryptionKeypair {
        public_key_b64: B64.encode(public.as_bytes()),
        private_key_b64: B64.encode(scalar),
        mlkem_public_key_b64: B64.encode(ek.to_bytes().as_slice()),
        mlkem_seed_b64: B64.encode(mlkem_seed),
    }
}

/// Seal a plaintext to a recipient's raw X25519 public key (base64). v1.
pub fn seal(recipient_pub_b64: &str, plaintext: &[u8]) -> Result<SealedEnvelope, ChatCryptoError> {
    seal_with(recipient_pub_b64, plaintext, None)
}

/// Seal v2 when `mlkem_pub_b64` is the recipient's raw ML-KEM-768 key. `None` is v1.
pub fn seal_with(
    recipient_pub_b64: &str,
    plaintext: &[u8],
    mlkem_pub_b64: Option<&str>,
) -> Result<SealedEnvelope, ChatCryptoError> {
    let recipient_raw =
        to_arr32(&B64.decode(recipient_pub_b64)?).ok_or(ChatCryptoError::BadRecipientKey)?;
    let recipient_pub = PublicKey::from(recipient_raw);

    let mut esk_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut esk_bytes);
    let esk = StaticSecret::from(esk_bytes);
    let epk = PublicKey::from(&esk);
    let shared = esk.diffie_hellman(&recipient_pub);
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);

    if let Some(mlkem_b64) = mlkem_pub_b64 {
        let mlkem_raw = B64.decode(mlkem_b64)?;
        if mlkem_raw.len() != 1184 {
            return Err(ChatCryptoError::BadMlkemKey);
        }
        let ek = EncapsulationKey::new_from_slice(&mlkem_raw).map_err(|_| ChatCryptoError::BadMlkemKey)?;
        let mut m = [0u8; 32];
        OsRng.fill_bytes(&mut m);
        let (kem_ct, kem_ss) = ek.encapsulate_deterministic(&m.into());
        let key = derive_key_v2(
            shared.as_bytes(),
            kem_ss.as_slice(),
            &recipient_raw,
            epk.as_bytes(),
            &mlkem_raw,
            kem_ct.as_slice(),
        );
        let cipher = Aes256Gcm::new((&key).into());
        let ct = cipher
            .encrypt(Nonce::from_slice(&iv), Payload { msg: plaintext, aad: &[] })
            .map_err(|_| ChatCryptoError::Decrypt)?;
        return Ok(SealedEnvelope {
            v: 2,
            alg: "x25519-mlkem768-hkdf-sha256-aes256gcm".to_string(),
            epk: B64.encode(epk.as_bytes()),
            kem: Some(B64.encode(kem_ct.as_slice())),
            iv: B64.encode(iv),
            ct: B64.encode(ct),
        });
    }

    let key = derive_key(shared.as_bytes(), &recipient_raw, epk.as_bytes());
    let cipher = Aes256Gcm::new((&key).into());
    let ct = cipher
        .encrypt(Nonce::from_slice(&iv), Payload { msg: plaintext, aad: &[] })
        .map_err(|_| ChatCryptoError::Decrypt)?;

    Ok(SealedEnvelope {
        v: 1,
        alg: "x25519-hkdf-sha256-aes256gcm".to_string(),
        epk: B64.encode(epk.as_bytes()),
        kem: None,
        iv: B64.encode(iv),
        ct: B64.encode(ct),
    })
}

/// Open a v1 envelope with the recipient's raw X25519 private scalar (base64).
pub fn open(env: &SealedEnvelope, private_scalar_b64: &str) -> Result<String, ChatCryptoError> {
    open_with(env, private_scalar_b64, None)
}

/// Open v1 or v2. v2 needs the 64-byte ML-KEM seed.
pub fn open_with(
    env: &SealedEnvelope,
    private_scalar_b64: &str,
    mlkem_seed_b64: Option<&str>,
) -> Result<String, ChatCryptoError> {
    if env.v != 1 && env.v != 2 {
        return Err(ChatCryptoError::BadEnvelope);
    }
    let scalar = to_arr32(&B64.decode(private_scalar_b64)?).ok_or(ChatCryptoError::BadPrivateKey)?;
    let secret = StaticSecret::from(scalar);
    let recipient_pub = PublicKey::from(&secret);
    let epk_raw = to_arr32(&B64.decode(&env.epk)?).ok_or(ChatCryptoError::BadEnvelope)?;
    let shared = secret.diffie_hellman(&PublicKey::from(epk_raw));
    let key = if env.v == 1 {
        derive_key(shared.as_bytes(), recipient_pub.as_bytes(), &epk_raw)
    } else {
        let seed_b64 = mlkem_seed_b64.ok_or(ChatCryptoError::MissingMlkemSeed)?;
        let seed_raw = B64.decode(seed_b64)?;
        let seed_arr: [u8; 64] = seed_raw.as_slice().try_into().map_err(|_| ChatCryptoError::BadPrivateKey)?;
        let kem_raw = B64.decode(env.kem.as_deref().unwrap_or(""))?;
        if kem_raw.len() != 1088 {
            return Err(ChatCryptoError::BadEnvelope);
        }
        let kem_ct: Ciphertext = kem_raw.as_slice().try_into().map_err(|_| ChatCryptoError::BadEnvelope)?;
        let (dk, ek) = MlKem768::from_seed(&seed_arr.into());
        let kem_ss = dk.decapsulate(&kem_ct);
        let mlkem_pub = ek.to_bytes();
        derive_key_v2(
            shared.as_bytes(),
            kem_ss.as_slice(),
            recipient_pub.as_bytes(),
            &epk_raw,
            mlkem_pub.as_slice(),
            kem_ct.as_slice(),
        )
    };

    let iv = B64.decode(&env.iv)?;
    let ct = B64.decode(&env.ct)?;
    let cipher = Aes256Gcm::new((&key).into());
    let pt = cipher
        .decrypt(Nonce::from_slice(&iv), Payload { msg: &ct, aad: &[] })
        .map_err(|_| ChatCryptoError::Decrypt)?;
    Ok(String::from_utf8_lossy(&pt).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let kp = derive_encryption_keypair(b"rust-secret");
        let env = seal(&kp.public_key_b64, b"hello rust").unwrap();
        assert_eq!(open(&env, &kp.private_key_b64).unwrap(), "hello rust");
    }

    #[test]
    fn deterministic_keypair() {
        let a = derive_encryption_keypair(b"same");
        let b = derive_encryption_keypair(b"same");
        assert_eq!(a.public_key_b64, b.public_key_b64);
        assert_ne!(derive_encryption_keypair(b"diff").public_key_b64, a.public_key_b64);
    }

    // Byte-compat with the node reference: this envelope was produced by the node's
    // src/security/chat-crypto.js for derive_encryption_keypair("rust-interop")
    // (regenerated 2026-09 from the node's current seal(); node, JS, Python and Rust all
    // derive the same public key).
    #[test]
    fn opens_node_sealed_envelope() {
        let kp = derive_encryption_keypair(b"rust-interop");
        assert_eq!(kp.public_key_b64, "KEuWmZUz5CWxn2QsMVq2ViPk6AQw5ZpFP7KYwiraiRs=");
        let env = SealedEnvelope {
            v: 1,
            alg: "x25519-hkdf-sha256-aes256gcm".to_string(),
            epk: "iEPANh2KxCPlu4HC29mjejV2w9WWRZQMKLv/jaWWX2Q=".to_string(),
            kem: None,
            iv: "ulySPK2YUEhQsL2X".to_string(),
            ct: "eUxra8/2d5RYGWoBwCCM6C7o5SjZPmtiVHislyZRzhMqRc73eERb".to_string(),
        };
        assert_eq!(open(&env, &kp.private_key_b64).unwrap(), "hello from node to rust");
    }

    #[test]
    fn mlkem_public_key_matches_node_pin() {
        let kp = derive_encryption_keypair(b"rust-interop");
        assert_eq!(kp.public_key_b64, "KEuWmZUz5CWxn2QsMVq2ViPk6AQw5ZpFP7KYwiraiRs=");
        assert_eq!(kp.mlkem_public_key_b64, RUST_INTEROP_MLKEM);
    }

    #[test]
    fn hybrid_round_trip() {
        let kp = derive_encryption_keypair(b"rust-secret");
        let env = seal_with(&kp.public_key_b64, b"hybrid", Some(&kp.mlkem_public_key_b64)).unwrap();
        assert_eq!(env.v, 2);
        assert_eq!(
            open_with(&env, &kp.private_key_b64, Some(&kp.mlkem_seed_b64)).unwrap(),
            "hybrid"
        );
        assert!(open(&env, &kp.private_key_b64).is_err());
    }

    #[test]
    fn wrong_key_fails() {
        let kp = derive_encryption_keypair(b"a");
        let other = derive_encryption_keypair(b"b");
        let env = seal(&kp.public_key_b64, b"x").unwrap();
        assert!(open(&env, &other.private_key_b64).is_err());
    }
}

// Frozen ML-KEM-768 encapsulation key for derive_encryption_keypair(b"rust-interop").
#[cfg(test)]
const RUST_INTEROP_MLKEM: &str = "t1Z+1RN3WqRkXdZq/Qo5qsl4DBwpR6wDaEE8x5ckiqcdhtFl+HjG1NR0h1kaNSKimpplBceOy2NVfROxD+RUPliUlWc2SwRKwwpjH2hHdFyJZRJ26rwIS8KWaow/dIS+3xaVKgWrKOB97fYksqK+xqYZLMmnN+IqfYO3YGVGvoR5U3WUPayim5lerCi6eCx+/bTAFJTOyAxCHypYGUsckVGc5Ltuk2g5sniAF6sCPmVZx2Aftlqv5zeCC+BcXNaqclI8O/vPngB+kdxwnvfHSXbFoglzGTFd1kO1V5Z+6kZZbHSvxSUIIpy/6LMCf3eZJSqEdLFdf4qIBjSuXOu5laFdcQETSEV3o4UZ/RfDX9micGmOiiVa6EksPlqqxfjNnoYZ5BMP6WGXSopHL6ItEDoSO5VIq2ZVZceDN5Rhehxx3VC99LoFpulrNBC3BAZEUGBKh2Vpz5JQnawEV6qiTxS90soB/ABoiqMSDnMUB0rHkcE5xFRL9ADPQuk1T/yxyLZ/J8wHcCaN7yKpIUSHGtxXxLuBhqsl0UIlMBlUauKe56EIdiO82aVt/xGPTzuKeMqAJHKnIhISMMgcEpMWVcqg9wZ9MOSW7riugIWBzEMP/Mh5dcRQ9qdO2IdJLLAQwfZWFCBgFhAcoMmCMAamecQBqPdZCJw7K9MtckMKOOIrj1x7WEVwRHeGT7YiiLNyuzIBxbANG/NbEzUqttq5cdZjUbmRvTGP0igAA0S1n1ITeIdzSeZAAjfPHwvErLpjsQqqc7u0RZRoCJTN6ROXzvFoAqIOMQcxgsFTapd+gfo8NBpjKwCy3NCaySfGlaK1q6FCq9dZ2tc3kdBAtIu4Kja8ixBBB/JJrTeb+SIJ4maThGUZHvssx7QTFUEmcgGUMEAwTGUY9XtoRjytQXaatXIaDVqA8TfA7fvHL6J0pDJ8LiEEEjVN72mnpZaWk5mp9PITGhcV9+McsJLO+LA4TbSjNhMre0CgVYyPLEaOz6iQFql89IShotpGPWB/xKp9tTPI2Dy1smuOHCDE0pmzZ9MtWolf0SAmOIVKxQBDiNFKTTC5ZyaF4YR7XSN5SNc2TcwStZAgRTcGzfwUOnZbsXgp6ICPmOI2zLqeqMhl6pQqHDlIjlgXSzacpvM5dHyDdLq6ReeECNZmOyBnQovOpDs+GCVVdnOHwLwtzmO8Ibc0R4vO+2t0nzx4HUI1NhkfPaGKN9kgJ2EHY/wi+hxEnRK9uzU7hhaZPmx23HlDV5R7sFSoIIIPXvKak4ET6CMEEfWjwTIejgYymOgZ8WWZQatiGLM/wRw+1oqd6qBA1rpTn8IW4mmnXhMO+sJCAZvKuvNzGhBL0yMSvBd50vRztlK/7/F5Ide1VTSjjEqg8YF77QEnHxxPoLd3WSV2xFZzAeahk/I0nnRxZ8KN/bBpe7RxT0etehIki1lm+5qPsaw1DYWjiTwxaGdkr3JabyrGsnZUissOG1RLrwJ+CMSMESi4txcOyBMJpkUKz5cGnqyGo9JRMYuha4Q9UOUQIgCu2fOf3gXWb6kyidRUCQVm3s+oTG4AqR3btu5RrjIXwr8=";
