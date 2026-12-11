use std::fs;
use std::io::Write;
use std::path::Path;

use hmac::{Hmac, Mac};
use rand::RngCore;
use scrypt::{Params as ScryptParams, scrypt};
use sha2::Sha256;
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::account::AccountIndex;
use crate::error::CoreError;
use crate::ffi;
use crate::seed::Seed;

pub const MMM1_MAGIC: &[u8] = b"XCOINMMM1\n";
pub const MMM2_MAGIC: &[u8] = b"XCOINMMM2\n";
pub const MMM3_MAGIC: &[u8] = b"XCOINMMM3\n";
pub const MMM4_MAGIC: &[u8] = b"XCOINMMM4\n";
pub const MMM5_MAGIC: &[u8] = b"XCOINMMM5\n";
pub const MMM5A: &[u8] = b"XCOINMMM5A";
pub const MMM5B: &[u8] = b"XCOINMMM5B";
pub const PAYLOAD_VERSION: u8 = 4;
pub const KIND_PASSPHRASE: u8 = 1;
pub const KIND_CARD: u8 = 2;
pub const KIND_NAMELOCK: u8 = 3;
pub const SLH_SEED_SIZE: usize = 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalletFormat {
    Mmm1,
    Mmm2,
    Mmm3,
    Mmm4,
    Mmm5Card,
    PlainSeed,
    Unknown,
}

impl WalletFormat {
    pub fn is_card_bound(self) -> bool {
        matches!(
            self,
            WalletFormat::Mmm2 | WalletFormat::Mmm3 | WalletFormat::Mmm5Card
        )
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct WalletSecret {
    bytes: Vec<u8>,
}

impl WalletSecret {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        WalletSecret {
            bytes: bytes.to_vec(),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

fn random_bytes(length: usize) -> Zeroizing<Vec<u8>> {
    let mut bytes = vec![0u8; length];
    rand::thread_rng().fill_bytes(&mut bytes);
    Zeroizing::new(bytes)
}

/// A scrypt-derived key pair: (encryption key, HMAC tag key).
type ScryptKeyPair = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

fn derive_scrypt_keys(secret: &[u8], salt: &[u8]) -> Result<ScryptKeyPair, CoreError> {
    let params = ScryptParams::new(15, 8, 1, 64)
        .map_err(|_| CoreError::Wallet("failed to construct scrypt parameters".to_string()))?;
    let mut derived = Zeroizing::new([0u8; 64]);
    scrypt(secret, salt, &params, derived.as_mut())
        .map_err(|_| CoreError::Wallet("scrypt key derivation failed".to_string()))?;
    let mut encryption = [0u8; 32];
    let mut mac = [0u8; 32];
    encryption.copy_from_slice(&derived[..32]);
    mac.copy_from_slice(&derived[32..]);
    Ok((Zeroizing::new(encryption), Zeroizing::new(mac)))
}

fn shake256_xor(
    encryption_key: &[u8; 32],
    nonce: &[u8],
    plaintext_len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut input = Vec::with_capacity(32 + nonce.len());
    input.extend_from_slice(encryption_key);
    input.extend_from_slice(nonce);
    let mut reader = Shake256::default();
    reader.update(&input);
    let mut stream = vec![0u8; plaintext_len];
    reader.finalize_xof().read(&mut stream);
    input.zeroize();
    Zeroizing::new(stream)
}

fn xor_payload(payload: &[u8], stream: &[u8]) -> Vec<u8> {
    payload
        .iter()
        .zip(stream)
        .map(|(&left, &right)| left ^ right)
        .collect()
}

fn hmac_sha256(key: &[u8], body: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts a 32-byte key");
    Mac::update(&mut mac, body);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    left.ct_eq(right).into()
}

pub fn encode_mmm1(seed: &Seed, passphrase: &str) -> Result<Vec<u8>, CoreError> {
    let seed_hex = seed.to_hex();
    let payload = hex::decode(seed_hex.as_str())
        .map_err(|_| CoreError::Wallet("failed to encode seed for wallet file".to_string()))?;
    let secret = WalletSecret::from_bytes(passphrase.as_bytes());
    let salt = random_bytes(16);
    let nonce = random_bytes(16);
    let (encryption_key, mac_key) = derive_scrypt_keys(secret.as_bytes(), &salt)?;
    let stream = shake256_xor(&encryption_key, &nonce, payload.len());
    let ciphertext = xor_payload(&payload, &stream);
    let mut body = Vec::with_capacity(MMM1_MAGIC.len() + 32 + payload.len());
    body.extend_from_slice(MMM1_MAGIC);
    body.extend_from_slice(&salt);
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&ciphertext);
    let mac = hmac_sha256(mac_key.as_slice(), &body);
    body.extend_from_slice(&mac);
    Ok(body)
}

pub fn decode_mmm1(blob: &[u8], passphrase: &str) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if blob.len() < MMM1_MAGIC.len() + 16 + 16 + 32 + 32 || !blob.starts_with(MMM1_MAGIC) {
        return Err(CoreError::Wallet("corrupt MMM1 wallet file".to_string()));
    }
    let salt = &blob[MMM1_MAGIC.len()..MMM1_MAGIC.len() + 16];
    let nonce_start = MMM1_MAGIC.len() + 16;
    let nonce = &blob[nonce_start..nonce_start + 16];
    let ciphertext = &blob[nonce_start + 16..blob.len() - 32];
    let mac = &blob[blob.len() - 32..];
    if !(32..=64).contains(&ciphertext.len()) {
        return Err(CoreError::Wallet("corrupt MMM1 wallet file".to_string()));
    }
    let secret = WalletSecret::from_bytes(passphrase.as_bytes());
    let (encryption_key, mac_key) = derive_scrypt_keys(secret.as_bytes(), salt)?;
    let expected_mac = hmac_sha256(mac_key.as_slice(), &blob[..blob.len() - 32]);
    if !constant_time_equal(&expected_mac, mac) {
        return Err(CoreError::Wallet(
            "wrong passphrase (or corrupt .mmm wallet file)".to_string(),
        ));
    }
    let stream = shake256_xor(&encryption_key, nonce, ciphertext.len());
    let payload = xor_payload(ciphertext, &stream);
    Ok(Zeroizing::new(payload))
}

pub fn encode_mmm2(
    seed: &Seed,
    factor: &[u8],
    family_hex: &str,
    passphrase: &str,
) -> Result<Vec<u8>, CoreError> {
    let family = hex::decode(family_hex)
        .map_err(|_| CoreError::Wallet("invalid MMM2 family".to_string()))?;
    if family.len() != 8 || factor.len() != 32 {
        return Err(CoreError::Wallet(
            "invalid MMM2 card factor or family".to_string(),
        ));
    }
    let seed_hex = seed.to_hex();
    let payload = hex::decode(seed_hex.as_str())
        .map_err(|_| CoreError::Wallet("failed to encode seed for MMM2 wallet".to_string()))?;
    let salt = random_bytes(16);
    let nonce = random_bytes(16);

    let mut secret = Zeroizing::new(Vec::with_capacity(factor.len() + passphrase.len()));
    secret.extend_from_slice(factor);
    secret.extend_from_slice(passphrase.as_bytes());
    let (encryption_key, mac_key) = derive_scrypt_keys(&secret, &salt)?;
    let stream = shake256_xor(&encryption_key, &nonce, payload.len());
    let ciphertext = xor_payload(&payload, &stream);

    let mut body = Vec::with_capacity(MMM2_MAGIC.len() + 8 + 32 + payload.len());
    body.extend_from_slice(MMM2_MAGIC);
    body.extend_from_slice(&family);
    body.extend_from_slice(&salt);
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&ciphertext);
    let mac = hmac_sha256(mac_key.as_slice(), &body);
    body.extend_from_slice(&mac);
    Ok(body)
}

pub fn decode_mmm2(
    blob: &[u8],
    factor: &[u8],
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if blob.len() < MMM2_MAGIC.len() + 8 + 16 + 16 + 32 + 32
        || !blob.starts_with(MMM2_MAGIC)
        || factor.len() != 32
    {
        return Err(CoreError::Wallet("corrupt MMM2 wallet file".to_string()));
    }
    let salt = &blob[18..34];
    let nonce = &blob[34..50];
    let ciphertext = &blob[50..blob.len() - 32];
    let mac = &blob[blob.len() - 32..];
    if !(32..=64).contains(&ciphertext.len()) {
        return Err(CoreError::Wallet("corrupt MMM2 wallet file".to_string()));
    }
    let mut secret = Zeroizing::new(Vec::with_capacity(factor.len() + passphrase.len()));
    secret.extend_from_slice(factor);
    secret.extend_from_slice(passphrase.as_bytes());
    let (encryption_key, mac_key) = derive_scrypt_keys(&secret, salt)?;
    let expected_mac = hmac_sha256(mac_key.as_slice(), &blob[..blob.len() - 32]);
    if !constant_time_equal(&expected_mac, mac) {
        return Err(CoreError::Wallet(
            "wrong card (or passphrase), or corrupt wallet file".to_string(),
        ));
    }
    let stream = shake256_xor(&encryption_key, nonce, ciphertext.len());
    let payload = xor_payload(ciphertext, &stream);
    Ok(Zeroizing::new(payload))
}

pub fn mmm2_family(blob: &[u8]) -> Option<[u8; 8]> {
    if !blob.starts_with(MMM2_MAGIC) || blob.len() < 18 {
        return None;
    }
    let mut family = [0u8; 8];
    family.copy_from_slice(&blob[10..18]);
    Some(family)
}

pub fn wallet_payload(seed: &Seed) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let ffi_seed = seed.ffi_seed()?;
    let slh_seed = ffi::derive_slh_seed_from_index_bytes(
        &ffi_seed,
        &AccountIndex::new(0)?.encode_for_derivation(),
    )?;
    let mut payload = Vec::with_capacity(2 + seed.len() + SLH_SEED_SIZE);
    payload.push(PAYLOAD_VERSION);
    payload.push(seed.len() as u8);
    payload.extend_from_slice(seed.as_bytes());
    payload.extend_from_slice(slh_seed.as_slice());
    Ok(Zeroizing::new(payload))
}

fn unseal(
    secret: &[u8],
    blob: &[u8],
    body_offset: usize,
    min_ciphertext: usize,
    max_ciphertext: usize,
    wrong_message: &str,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if blob.len() < body_offset + 16 + 16 + min_ciphertext + 32 {
        return Err(CoreError::Wallet("corrupt .mmm wallet file".to_string()));
    }
    let salt = &blob[body_offset..body_offset + 16];
    let nonce = &blob[body_offset + 16..body_offset + 32];
    let ciphertext = &blob[body_offset + 32..blob.len() - 32];
    let mac = &blob[blob.len() - 32..];
    if !(min_ciphertext..=max_ciphertext).contains(&ciphertext.len()) {
        return Err(CoreError::Wallet("corrupt .mmm wallet file".to_string()));
    }
    let (encryption_key, mac_key) = derive_scrypt_keys(secret, salt)?;
    let expected_mac = hmac_sha256(mac_key.as_slice(), &blob[..blob.len() - 32]);
    if !constant_time_equal(&expected_mac, mac) {
        return Err(CoreError::Wallet(wrong_message.to_string()));
    }
    let stream = shake256_xor(&encryption_key, nonce, ciphertext.len());
    let plaintext = xor_payload(ciphertext, &stream);
    Ok(Zeroizing::new(plaintext))
}

fn seal(secret: &[u8], prefix: &[u8], payload: &[u8]) -> Result<Vec<u8>, CoreError> {
    let salt = random_bytes(16);
    let nonce = random_bytes(16);
    let (encryption_key, mac_key) = derive_scrypt_keys(secret, &salt)?;
    let stream = shake256_xor(&encryption_key, &nonce, payload.len());
    let ciphertext = xor_payload(payload, &stream);
    let mut body = Vec::with_capacity(prefix.len() + 32 + ciphertext.len());
    body.extend_from_slice(prefix);
    body.extend_from_slice(&salt);
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&ciphertext);
    let mac = hmac_sha256(mac_key.as_slice(), &body);
    body.extend_from_slice(&mac);
    Ok(body)
}

pub fn parse_wallet_payload(payload: &[u8]) -> Result<Zeroizing<Seed>, CoreError> {
    if payload.len() < 2 || payload[0] != PAYLOAD_VERSION {
        return Err(CoreError::Wallet(
            "unknown .mmm payload version".to_string(),
        ));
    }
    let seed_len = payload[1] as usize;
    if !(32..=64).contains(&seed_len) || payload.len() != 2 + seed_len + SLH_SEED_SIZE {
        return Err(CoreError::Wallet("corrupt .mmm payload".to_string()));
    }
    let seed_bytes = &payload[2..2 + seed_len];
    let stored_slh_seed = &payload[2 + seed_len..];
    let seed = Zeroizing::new(Seed::from_bytes(seed_bytes)?);
    let ffi_seed = seed.ffi_seed()?;
    let derived_slh_seed = ffi::derive_slh_seed_from_index_bytes(
        &ffi_seed,
        &AccountIndex::new(0)?.encode_for_derivation(),
    )?;
    if !constant_time_equal(stored_slh_seed, derived_slh_seed.as_slice()) {
        return Err(CoreError::Wallet(
            "the SLH-DSA seed stored in this wallet does not match the seed derived from its master seed"
                .to_string(),
        ));
    }
    Ok(seed)
}

#[derive(Clone, Debug)]
pub struct WalletHeader {
    pub version: u8,
    pub kind: u8,
    pub family: Option<[u8; 8]>,
    pub body_offset: usize,
}

pub fn wallet_header(blob: &[u8]) -> Result<Option<WalletHeader>, CoreError> {
    if blob.starts_with(MMM4_MAGIC) {
        if blob.len() < 11 {
            return Err(CoreError::Wallet("corrupt MMM4 wallet file".to_string()));
        }
        let kind = blob[10];
        match kind {
            KIND_PASSPHRASE => Ok(Some(WalletHeader {
                version: 4,
                kind,
                family: None,
                body_offset: 11,
            })),
            KIND_CARD | KIND_NAMELOCK => {
                if blob.len() < 19 {
                    return Err(CoreError::Wallet("corrupt MMM4 wallet file".to_string()));
                }
                let mut family = [0u8; 8];
                family.copy_from_slice(&blob[11..19]);
                Ok(Some(WalletHeader {
                    version: 4,
                    kind,
                    family: Some(family),
                    body_offset: 19,
                }))
            }
            _ => Err(CoreError::Wallet("unknown .mmm wallet kind".to_string())),
        }
    } else if blob.starts_with(MMM3_MAGIC) {
        if blob.len() < 18 {
            return Err(CoreError::Wallet("corrupt MMM3 wallet file".to_string()));
        }
        let mut family = [0u8; 8];
        family.copy_from_slice(&blob[10..18]);
        Ok(Some(WalletHeader {
            version: 3,
            kind: KIND_NAMELOCK,
            family: Some(family),
            body_offset: 18,
        }))
    } else if blob.starts_with(MMM2_MAGIC) {
        if blob.len() < 18 {
            return Err(CoreError::Wallet("corrupt MMM2 wallet file".to_string()));
        }
        let mut family = [0u8; 8];
        family.copy_from_slice(&blob[10..18]);
        Ok(Some(WalletHeader {
            version: 2,
            kind: KIND_CARD,
            family: Some(family),
            body_offset: 18,
        }))
    } else if blob.starts_with(MMM1_MAGIC) {
        Ok(Some(WalletHeader {
            version: 1,
            kind: KIND_PASSPHRASE,
            family: None,
            body_offset: 10,
        }))
    } else {
        Ok(None)
    }
}

pub fn detect_wallet_format(path: &Path) -> Result<WalletFormat, CoreError> {
    let blob = match fs::read(path) {
        Ok(blob) => blob,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(CoreError::Wallet(format!(
                "no wallet at {}",
                path.display()
            )));
        }
        Err(error) => return Err(CoreError::Io(error)),
    };
    if blob.starts_with(MMM5_MAGIC) {
        Ok(WalletFormat::Mmm5Card)
    } else if let Some(header) = wallet_header(&blob)? {
        match header.version {
            1 => Ok(WalletFormat::Mmm1),
            2 => Ok(WalletFormat::Mmm2),
            3 => Ok(WalletFormat::Mmm3),
            4 => Ok(WalletFormat::Mmm4),
            _ => Ok(WalletFormat::Unknown),
        }
    } else if !blob.is_empty() {
        Ok(WalletFormat::PlainSeed)
    } else {
        Ok(WalletFormat::Unknown)
    }
}

pub fn encode_mmm4(
    kind: u8,
    family: Option<[u8; 8]>,
    secret: &[u8],
    seed: &Seed,
) -> Result<Vec<u8>, CoreError> {
    if kind != KIND_PASSPHRASE && kind != KIND_CARD {
        return Err(CoreError::Wallet(
            "unsupported MMM4 wallet kind".to_string(),
        ));
    }
    let mut prefix = Vec::new();
    prefix.extend_from_slice(MMM4_MAGIC);
    prefix.push(kind);
    if kind == KIND_CARD {
        let family = family
            .ok_or_else(|| CoreError::Wallet("MMM4 card wallet requires a family".to_string()))?;
        prefix.extend_from_slice(&family);
    }
    let payload = wallet_payload(seed)?;
    seal(secret, &prefix, &payload)
}

pub fn decode_mmm4(blob: &[u8], secret: &[u8]) -> Result<Zeroizing<Seed>, CoreError> {
    let header = wallet_header(blob)?
        .ok_or_else(|| CoreError::Wallet("not an MMM4 wallet file".to_string()))?;
    if header.version != 4 {
        return Err(CoreError::Wallet("not an MMM4 wallet file".to_string()));
    }
    let wrong = match header.kind {
        KIND_PASSPHRASE => "wrong passphrase (or corrupt .mmm wallet file)",
        KIND_CARD => "wrong card (or passphrase), or corrupt wallet file",
        _ => "corrupt .mmm wallet file",
    };
    let payload = unseal(
        secret,
        blob,
        header.body_offset,
        2 + 32 + SLH_SEED_SIZE,
        2 + 64 + SLH_SEED_SIZE,
        wrong,
    )?;
    parse_wallet_payload(&payload)
}

/// The three embedded parts of an MMM5 file: (family, a, b).
pub type Mmm5Parts = (Vec<u8>, Vec<u8>, Vec<u8>);

pub fn mmm5_parts(blob: &[u8]) -> Result<Mmm5Parts, CoreError> {
    if !blob.starts_with(MMM5_MAGIC) || blob.len() < 21 {
        return Err(CoreError::Wallet("corrupt MMM5 wallet file".to_string()));
    }
    if blob[10] != KIND_CARD {
        return Err(CoreError::Wallet("unknown .mmm wallet kind".to_string()));
    }
    let family = blob[11..19].to_vec();
    let length_a = u16::from_be_bytes([blob[19], blob[20]]) as usize;
    if blob.len() < 21 + length_a {
        return Err(CoreError::Wallet("corrupt MMM5 wallet file".to_string()));
    }
    let a = blob[21..21 + length_a].to_vec();
    let b = blob[21 + length_a..].to_vec();
    if !a.starts_with(MMM5A) || !b.starts_with(MMM5B) {
        return Err(CoreError::Wallet("corrupt MMM5 wallet file".to_string()));
    }
    Ok((family, a, b))
}

pub fn encode_mmm5(
    family: &[u8],
    cards_json: &[u8],
    passphrase: &str,
    seed: Option<&Seed>,
    factor: Option<&[u8]>,
    sealed_b: Option<&[u8]>,
) -> Result<Vec<u8>, CoreError> {
    if passphrase.is_empty() {
        return Err(CoreError::Wallet(
            "a one-file card wallet needs a passphrase".to_string(),
        ));
    }
    if family.len() != 8 {
        return Err(CoreError::Wallet("invalid MMM5 family".to_string()));
    }
    let a = seal(passphrase.as_bytes(), MMM5A, cards_json)?;
    let b = if let Some(sealed_b) = sealed_b {
        sealed_b.to_vec()
    } else {
        let seed = seed.ok_or_else(|| {
            CoreError::Wallet("MMM5 wallet requires a seed or sealed seed block".to_string())
        })?;
        let factor = factor
            .ok_or_else(|| CoreError::Wallet("MMM5 wallet requires a card factor".to_string()))?;
        let mut secret = Zeroizing::new(Vec::with_capacity(factor.len() + passphrase.len()));
        secret.extend_from_slice(factor);
        secret.extend_from_slice(passphrase.as_bytes());
        let payload = wallet_payload(seed)?;
        seal(&secret, MMM5B, &payload)?
    };
    if a.len() > u16::MAX as usize {
        return Err(CoreError::Wallet(
            "MMM5 card block is too large".to_string(),
        ));
    }
    let mut blob = Vec::new();
    blob.extend_from_slice(MMM5_MAGIC);
    blob.push(KIND_CARD);
    blob.extend_from_slice(family);
    blob.extend_from_slice(&(a.len() as u16).to_be_bytes());
    blob.extend_from_slice(&a);
    blob.extend_from_slice(&b);
    Ok(blob)
}

pub fn decode_mmm5_cards(
    blob: &[u8],
    passphrase: &str,
) -> Result<Vec<serde_json::Value>, CoreError> {
    let (_, a, _) = mmm5_parts(blob)?;
    let raw = unseal(
        passphrase.as_bytes(),
        &a,
        MMM5A.len(),
        2,
        u16::MAX as usize,
        "wrong passphrase (or corrupt .mmm wallet file)",
    )?;
    let cards: Vec<serde_json::Value> = serde_json::from_slice(&raw)
        .map_err(|_| CoreError::Wallet("corrupt .mmm wallet file (card block)".to_string()))?;
    Ok(cards)
}

pub fn decode_mmm5_seed(
    blob: &[u8],
    factor: &[u8],
    passphrase: &str,
) -> Result<Zeroizing<Seed>, CoreError> {
    let (_, _, b) = mmm5_parts(blob)?;
    let mut secret = Zeroizing::new(Vec::with_capacity(factor.len() + passphrase.len()));
    secret.extend_from_slice(factor);
    secret.extend_from_slice(passphrase.as_bytes());
    let payload = unseal(
        &secret,
        &b,
        MMM5B.len(),
        2 + 32 + SLH_SEED_SIZE,
        2 + 64 + SLH_SEED_SIZE,
        "wrong card (or passphrase), or corrupt wallet file",
    )?;
    parse_wallet_payload(&payload)
}

pub fn write_wallet_atomic(path: &Path, blob: &[u8]) -> Result<(), CoreError> {
    // `Path::new("wallet.mmm").parent()` is Some(""), and create_dir_all("")
    // fails with ENOENT; treat an empty parent as the current directory.
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(unix)]
    let parent_exists = parent.exists();
    fs::create_dir_all(parent).map_err(CoreError::Io)?;
    #[cfg(unix)]
    if !parent_exists {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(CoreError::Io)?;
    }

    let unique = random_bytes(6);
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy(),
        hex::encode(unique.as_slice())
    ));
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?
    };
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    file.write_all(blob)?;
    file.flush()?;
    file.sync_all()?;
    drop(file);

    // rename() replaces an existing target atomically on the same filesystem,
    // so in-place re-writes (`encrypt`) work as well as fresh creates.
    match fs::rename(&temporary, path) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = fs::remove_file(&temporary);
            Err(CoreError::Io(error))
        }
    }
}

pub fn read_seed(path: &Path) -> Result<Zeroizing<Seed>, CoreError> {
    let blob = fs::read(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => CoreError::Wallet(format!(
            "no wallet at {}; run wallet creation first",
            path.display()
        )),
        _ => CoreError::Io(error),
    })?;
    if blob.starts_with(MMM1_MAGIC) {
        return Err(CoreError::Wallet(
            "passphrase-protected wallet requires an explicit passphrase".to_string(),
        ));
    }
    if blob.starts_with(MMM4_MAGIC) {
        return Err(CoreError::Wallet(
            "MMM4 wallet requires an explicit passphrase or card factor".to_string(),
        ));
    }
    if blob.starts_with(MMM5_MAGIC) {
        return Err(CoreError::Wallet(
            "MMM5 card wallet requires a passphrase and card factor".to_string(),
        ));
    }
    let text = std::str::from_utf8(&blob)
        .map_err(|_| CoreError::Wallet("not a wallet file (unrecognized format)".to_string()))?;
    let text = text.trim();
    // A legacy plaintext wallet is just the 64-hex seed; anything that is not
    // hex of a plausible seed length is not a wallet file at all.
    let looks_like_seed = text.len() >= 64
        && text.len() <= 128
        && text.len() % 2 == 0
        && text.bytes().all(|byte| byte.is_ascii_hexdigit());
    if !looks_like_seed {
        return Err(CoreError::Wallet(
            "not a wallet file (unrecognized format)".to_string(),
        ));
    }
    let seed = Seed::from_hex(text)?;
    Ok(Zeroizing::new(seed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed_ab() -> Seed {
        Seed::from_bytes(&[0xab; 32]).unwrap()
    }

    #[test]
    fn mmm1_roundtrip_and_tamper_detection() {
        let seed = seed_ab();
        let blob = encode_mmm1(&seed, "correct horse").unwrap();
        assert!(blob.starts_with(MMM1_MAGIC));
        let restored = decode_mmm1(&blob, "correct horse").unwrap();
        assert_eq!(restored.as_slice(), seed.as_bytes());
        assert!(decode_mmm1(&blob, "wrong").is_err());

        let mut tampered = blob;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(decode_mmm1(&tampered, "correct horse").is_err());
    }

    #[test]
    fn mmm2_roundtrip_and_wrong_factor() {
        let seed = seed_ab();
        let factor = vec![0x42; 32];
        let family = "0123456789abcdef";
        let blob = encode_mmm2(&seed, &factor, family, "pw").unwrap();
        assert_eq!(
            mmm2_family(&blob),
            Some(hex::decode(family).unwrap().try_into().unwrap())
        );
        let restored = decode_mmm2(&blob, &factor, "pw").unwrap();
        assert_eq!(restored.as_slice(), seed.as_bytes());
        assert!(decode_mmm2(&blob, &[0x43; 32], "pw").is_err());
    }

    #[test]
    fn mmm4_payload_roundtrip() {
        let seed = seed_ab();
        let blob = encode_mmm4(KIND_PASSPHRASE, None, b"password", &seed).unwrap();
        let restored = decode_mmm4(&blob, b"password").unwrap();
        assert_eq!(restored.as_bytes(), seed.as_bytes());
        assert!(decode_mmm4(&blob, b"wrong").is_err());
    }

    #[test]
    fn mmm5_card_records_and_seed_roundtrip() {
        let seed = seed_ab();
        let factor = vec![0x24; 32];
        let family = vec![0x11; 8];
        let cards = br#"[{"uid":"010203","state":"provisioned"}]"#;
        let blob = encode_mmm5(
            &family,
            cards,
            "correct horse",
            Some(&seed),
            Some(&factor),
            None,
        )
        .unwrap();
        let decoded_cards = decode_mmm5_cards(&blob, "correct horse").unwrap();
        assert_eq!(decoded_cards.len(), 1);
        assert_eq!(decoded_cards[0]["uid"], "010203");
        let restored = decode_mmm5_seed(&blob, &factor, "correct horse").unwrap();
        assert_eq!(restored.as_bytes(), seed.as_bytes());
        assert!(decode_mmm5_seed(&blob, &[0x25; 32], "correct horse").is_err());
    }

    #[test]
    fn wallet_payload_pins_index_zero_slh_seed() {
        let seed = seed_ab();
        let payload = wallet_payload(&seed).unwrap();
        assert_eq!(payload[0], PAYLOAD_VERSION);
        assert_eq!(payload[1], 32);
        assert_eq!(payload.len(), 2 + 32 + SLH_SEED_SIZE);
        assert_eq!(
            parse_wallet_payload(&payload).unwrap().as_bytes(),
            seed.as_bytes()
        );
    }
}
